#requires -Version 7.0
<#
.SYNOPSIS
  Let's Encrypt certificates for public web apps on Azure Container Apps, issued and renewed from the c360 Docker host.
  Dry run by default (checks only); -Apply sets up and issues; -Renew is what the daily scheduled task runs.
.DESCRIPTION
  One certificate per host name, for example app1.example.com served by Container App "app-one".
  How it works:
    * Posh-ACME issues the certificate with a DNS-01 challenge through the GoDaddy DNS API, so the app needs no open
      port and no code change. Posh-ACME keeps its state in its normal folder, which c360 already reads, so the new
      certificates show up on the Expiry and Inventory pages by themselves.
    * The full-chain PFX is uploaded to the app's Container Apps environment and bound to the host name (SNI).
    * A daily scheduled task (-Renew) renews about 30 days before expiry, uploads the new certificate, rebinds it and
      deletes the old one from the environment.
  Run it yourself on the c360 Docker host in PowerShell 7. Nothing is printed that is secret.

  Dry run (default): signs in to Azure (browser), finds each Container App, checks DNS at GoDaddy, Posh-ACME and the
  Let's Encrypt account, and prints PASS/FAIL plus what -Apply would change. If the GoDaddy API key is not in the
  SecretManagement vault yet it asks for it (hidden prompt) and stores it there; that is the only thing a dry run writes.
  GoDaddy credential: by default a Classic key/secret (developer.godaddy.com/keys, Production). It never expires, so
  the vault metadata records the date it was stored (shown on the c360 Secrets page) and the run warns after a year.
  -NewGoDaddyKey -UsePat stores a Personal Access Token instead (narrower: only scopes domains.domain:read and
  domains.dns:update, with an expiry date kept in the metadata). Needs Posh-ACME 4.34+ (installed if older).

  -Apply (first time; it changes things, so run it only when you mean it):
    1. Entra app registration "C360-PublicTls-Deployer" with a 12-month client secret written straight into the
       vault as c360-tls-deployer-secret (never printed), and a custom Azure role "c360 TLS certificate deployer"
       (upload certificates to a Container Apps environment and bind host names; it cannot read app secrets) assigned
       on each app's resource group.
    2. GoDaddy DNS: CNAME <host> -> the app's Azure name and TXT asuid.<host> = the environment's verification ID.
       It refuses to overwrite a CNAME that points somewhere else. Leftover _acme-challenge TXT records are deleted.
    3. Let's Encrypt production certificate (EC P-384) via Posh-ACME + GoDaddy; upload; bind; old copies removed.
    4. Entra sign-in: app registrations whose redirect URIs use the app's Azure name get the same URIs on the new
       host name added (the old ones stay), so sign-in keeps working on both names.
    5. Scheduled task "c360 public TLS renewal" (daily 03:17, runs -Renew as you). Settings saved in
       config/public-tls.json (gitignored).
  -Renew: no sign-in prompt; uses the app registration's secret from the vault. Renews what is due, then makes sure
       each app serves the newest certificate. Log: local/public-tls.log.
  -CheckOnly: the checks only, with the stored app registration (no browser sign-in), after the first -Apply.
  -KeyVault <name>: an Azure Key Vault (RBAC) becomes the store: the GoDaddy credential is read from it first (copied
  there on -Apply), every issued certificate is imported into it as le-<host> (versions on each renewal), and the
  app registration gets only Key Vault Secrets User + Key Vault Certificates Officer on that vault. Saved after -Apply.
  A host whose Container App is not deployed yet is reported as SKIP (not a failure); run -Apply again once it exists.
  'host.name=hold' keeps a name on the list without publishing anything for it (an app without sign-in yet).
.EXAMPLE
  pwsh -File .\tools\Invoke-C360PublicTls.ps1 -Hosts 'app1.example.com=app-one','app2.example.com=app-two'
  pwsh -File .\tools\Invoke-C360PublicTls.ps1 -Hosts 'app1.example.com=app-one','app2.example.com=app-two' -Apply
  pwsh -File .\tools\Invoke-C360PublicTls.ps1 -CheckOnly
  pwsh -File .\tools\Invoke-C360PublicTls.ps1 -Renew -Force      # renew now even if not due
#>
[CmdletBinding()]
param(
    [string[]]$Hosts,                 # 'host.name=containerAppName' ('=hold' reserves a name without publishing); saved after -Apply
    [switch]$Apply,
    [switch]$Renew,
    [switch]$CheckOnly,
    [switch]$Force,                   # with -Renew: renew even when not due
    [switch]$NewGoDaddyKey,           # ask for the GoDaddy token again and replace the stored one
    [switch]$UsePat,                  # store a GoDaddy Personal Access Token (DNS scopes only) instead of a Classic key
    [switch]$NewSecret,               # with -Apply: add a fresh app registration secret
    [string]$SubscriptionId,
    [string]$KeyVault,                # Azure Key Vault that holds the GoDaddy credential and a copy of each PFX; saved after -Apply
    [string]$TenantId,
    [string]$Contact,                 # e-mail for a new Let's Encrypt account (only if none exists yet)
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$Vault,
    [string]$AppName = 'C360-PublicTls-Deployer',
    [string]$RoleName = 'c360 TLS certificate deployer',
    [string]$TaskName = 'c360 public TLS renewal'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'C360.LocalModules.ps1')   # modules on this computer before OneDrive copies
$Arm = 'https://management.azure.com'
$AppApi = 'api-version=2024-03-01'
$AuthApi = 'api-version=2022-04-01'
$SecretName = 'c360-tls-deployer-secret'
$GdKeyName = 'godaddy-api-key'; $GdSecretName = 'godaddy-api-secret'; $GdPatName = 'godaddy-pat'
$MinPoshAcme = [version]'4.34.0'   # first version with the GoDaddyV3 plugin (Personal Access Token)
$stateFile = Join-Path $Repo 'config/public-tls.json'
$logFile = Join-Path $Repo 'local/public-tls.log'
$script:fails = 0
$mode = if ($Renew) { 'RENEW' } elseif ($CheckOnly) { 'CHECK' } elseif ($Apply) { 'APPLY' } else { 'DRYRUN' }

function Log($m, $c = 'Gray') {
    Write-Host $m -ForegroundColor $c
    if ($Renew) { try { New-Item -ItemType Directory -Force (Split-Path $logFile) | Out-Null; Add-Content $logFile ("{0:u} {1}" -f (Get-Date).ToUniversalTime(), $m) } catch {} }
}
function Pass($m) { Log "PASS  $m" Green }
function Fail($m, $fix) { $script:fails++; Log "FAIL  $m" Red; if ($fix) { Log "      Fix: $fix" Red } }
function Warn($m) { Log "WARN  $m" Yellow }
function Plan($m) { Log "WOULD $m" Cyan }
function Did($m) { Log "DONE  $m" Green }
# Any error that stops the script goes to the log too, so a failed 3 AM renewal shows why (not only "0x1").
trap { Log "FAIL  stopped: $($_.Exception.Message)" Red; exit 1 }

# ---------------- settings ----------------
$dotenv = @{}
$envFile = Join-Path $Repo '.env'
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ?? 'c360')
$Contact = $Contact ? $Contact : $dotenv.C360_ACME_CONTACT
$state = if (Test-Path $stateFile) { Get-Content $stateFile -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
if (-not $TenantId) { $TenantId = $state.tenantId ?? $dotenv.F360_TENANT_ID }
if (-not $SubscriptionId) { $SubscriptionId = $state.subscriptionId }

$targets = [System.Collections.Generic.List[hashtable]]::new()
if ($Hosts) {
    # pwsh -File passes "-Hosts 'a','b'" as ONE string with the quotes in it: split on commas, strip quotes.
    $entries = @($Hosts | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim("'", '"').Trim() } | Where-Object { $_ })
    foreach ($h in $entries) {
        if ($h -notmatch '^\s*([a-z0-9.-]+\.[a-z]{2,})\s*=\s*([a-z0-9-]+)\s*$') { throw "Bad -Hosts entry '$h'. Use host.name=containerAppName" }
        $targets.Add(@{ host = $Matches[1].ToLower(); app = $Matches[2].ToLower() })
    }
} elseif ($state.hosts) { foreach ($t in $state.hosts) { $targets.Add(@{ host = $t.host; app = $t.app }) } }
if (-not $targets.Count) { throw "No host names. First run: -Hosts 'host.name=containerAppName', ... (saved after -Apply)." }
foreach ($t in $targets) {
    $labels = $t.host.Split('.')
    if ($labels.Count -lt 3) { throw "$($t.host): use a sub-domain (app.example.com); the zone apex cannot be a CNAME." }
    $t.zone = ($labels[-2..-1] -join '.')
    $t.record = ($labels[0..($labels.Count - 3)] -join '.')
}

Log "== c360 public TLS on $env:COMPUTERNAME ($mode)  hosts: $(($targets | ForEach-Object { "$($_.host) -> $($_.app)" }) -join ', ')" Cyan

# ---------------- prerequisites ----------------
if (-not (Get-Command Get-Secret -ErrorAction SilentlyContinue)) { throw 'Microsoft.PowerShell.SecretManagement is not installed.' }
$pa = Get-Module -ListAvailable Posh-ACME -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
if (-not $pa -or $pa.Version -lt $MinPoshAcme) {
    if ($Renew -or $CheckOnly) { throw "Posh-ACME $MinPoshAcme or later is needed (found $($pa.Version)). Run this once without -Renew/-CheckOnly." }
    Log "Installing Posh-ACME $MinPoshAcme or later for this user (PowerShell Gallery; existing Let's Encrypt state is kept)..."
    Install-Module Posh-ACME -Scope CurrentUser -Force -MinimumVersion $MinPoshAcme
}
# Newest installed copy first: a copy in a OneDrive-synced Documents folder can be a cloud-only placeholder that
# fails to load at 3 AM ("The cloud file provider is not running"), while one in Program Files always loads.
$pa = Get-Module Posh-ACME -ListAvailable | Where-Object Version -ge $MinPoshAcme | Sort-Object Version -Descending | Select-Object -First 1
if ($pa) { Import-Module $pa.Path } else { Import-Module Posh-ACME -MinimumVersion $MinPoshAcme }
function VaultGet($name) { try { Get-Secret -Vault $Vault -Name $name -ErrorAction Stop } catch { $null } }
function Plain($s) { if ($s -is [securestring]) { ConvertFrom-SecureString $s -AsPlainText } else { [string]$s } }

# ---------------- Azure sign-in ----------------
$useSp = $Renew -or $CheckOnly
$script:tokens = @{}
function SpToken($resource) {
    if ($script:tokens[$resource]) { return $script:tokens[$resource] }
    $sec = VaultGet $SecretName
    if (-not $sec -or -not $state.clientId) { throw "No stored app registration ($SecretName / config/public-tls.json). Run -Apply first." }
    $r = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$($state.tenantId)/oauth2/v2.0/token" -Body @{
        grant_type = 'client_credentials'; client_id = $state.clientId; client_secret = (Plain $sec); scope = "$resource/.default" }
    $script:tokens[$resource] = $r.access_token; $r.access_token
}
function Connect-Az {
    Log 'Signing in to Azure (a browser opens; use your Azure admin account)...'
    $c = @{ WarningAction = 'SilentlyContinue'; ErrorAction = 'Stop' }; if ($TenantId) { $c.TenantId = $TenantId }
    Connect-AzAccount @c | Out-Null
}
function AzToken($resource) {
    if ($useSp) { return SpToken $resource }
    if ($script:tokens[$resource]) { return $script:tokens[$resource] }
    # An Az context can survive while its token cache is empty ("SharedTokenCacheCredential ... No accounts were
    # found in the cache"): sign in again once and retry.
    try { $t = Get-AzAccessToken -ResourceUrl $resource -WarningAction SilentlyContinue -ErrorAction Stop }
    catch { Log "      Azure token not available ($($_.Exception.Message.Split([Environment]::NewLine)[0])); signing in again." Yellow; Connect-Az; $t = Get-AzAccessToken -ResourceUrl $resource -WarningAction SilentlyContinue -ErrorAction Stop }
    $script:tokens[$resource] = Plain $t.Token
    $script:tokens[$resource]
}
if (-not $useSp) {
    if (-not (Get-Module -ListAvailable Az.Accounts -ErrorAction SilentlyContinue)) { Log 'Installing Az.Accounts for this user (PowerShell Gallery)...'; Install-Module Az.Accounts -Scope CurrentUser -Force }
    Import-Module Az.Accounts
    try { Update-AzConfig -EnableLoginByWam $false -Scope Process -WarningAction SilentlyContinue | Out-Null } catch {}
    $ctx = Get-AzContext
    if (-not $ctx -or ($TenantId -and $ctx.Tenant.Id -ne $TenantId)) { Connect-Az; $ctx = Get-AzContext }
    $TenantId = $ctx.Tenant.Id
    $null = AzToken $Arm   # proves the token cache works now (signs in again if it does not)
    $ctx = Get-AzContext
    Log "Azure: $($ctx.Account.Id), tenant $TenantId"
}
function ArmCall($method, $uri, $body, [switch]$NoThrow) {
    if ($uri -notmatch '^https://') { $uri = "$Arm$uri" }
    for ($try = 1; ; $try++) {
        $p = @{ Method = $method; Uri = $uri; Headers = @{ Authorization = "Bearer $(AzToken $Arm)" }; ResponseHeadersVariable = 'rh'; StatusCodeVariable = 'sc'; SkipHttpErrorCheck = $true }
        if ($null -ne $body) { $p.Body = ($body | ConvertTo-Json -Depth 20); $p.ContentType = 'application/json' }
        $r = Invoke-RestMethod @p
        if ($sc -in 429, 500, 502, 503, 504 -and $try -lt 5) { Start-Sleep -Seconds (5 * $try); continue }
        if ($sc -ge 400) { if ($NoThrow) { return $null }; throw "Azure $method $uri -> HTTP $sc $(($r | ConvertTo-Json -Depth 5 -Compress))" }
        if ($sc -in 201, 202 -and ($rh['Azure-AsyncOperation'] -or $rh['Location'])) {
            $poll = [string](@($rh['Azure-AsyncOperation'] ?? $rh['Location'])[0])
            for ($i = 0; $i -lt 60; $i++) {
                Start-Sleep -Seconds 5
                $st = Invoke-RestMethod -Uri $poll -Headers @{ Authorization = "Bearer $(AzToken $Arm)" } -SkipHttpErrorCheck -StatusCodeVariable psc
                if ($psc -eq 202) { continue }
                if ($st.status -and $st.status -notin 'Succeeded', 'Failed', 'Canceled') { continue }
                if ($st.status -in 'Failed', 'Canceled') { throw "Azure $method $uri -> $($st.status): $(($st.error | ConvertTo-Json -Compress))" }
                break
            }
            if ($method -ne 'DELETE') { return ArmCall GET ($uri -replace '\?.*$', "?$AppApi") }
        }
        return $r
    }
}
function Graph($method, $path, $body) {
    $p = @{ Method = $method; Uri = "https://graph.microsoft.com/v1.0$path"; Headers = @{ Authorization = "Bearer $(AzToken 'https://graph.microsoft.com')" } }
    if ($null -ne $body) { $p.Body = ($body | ConvertTo-Json -Depth 10); $p.ContentType = 'application/json' }
    Invoke-RestMethod @p
}

# ---------------- Key Vault (optional: -KeyVault, saved after -Apply) ----------------
$kvName = if ($KeyVault) { $KeyVault.ToLower() } else { $state.keyVault }
function Kv($method, $path, $body, [switch]$NoThrow) {
    $p = @{ Method = $method; Uri = "https://$kvName.vault.azure.net$path$(if ($path -match '\?') { '&' } else { '?' })api-version=7.4"; Headers = @{ Authorization = "Bearer $(AzToken 'https://vault.azure.net')" }; SkipHttpErrorCheck = $true; StatusCodeVariable = 'ksc' }
    if ($null -ne $body) { $p.Body = ($body | ConvertTo-Json -Depth 10); $p.ContentType = 'application/json' }
    $r = Invoke-RestMethod @p
    if ($ksc -ge 400) { if ($NoThrow) { return $null }; throw "Key Vault $kvName $method $path -> HTTP $ksc $(($r.error | ConvertTo-Json -Compress))" }
    $r
}
$kvGd = @{}
if ($kvName) {
    foreach ($n in $GdKeyName, $GdSecretName, $GdPatName) { $v = Kv GET "/secrets/$n" -NoThrow; if ($v.value) { $kvGd[$n] = ConvertTo-SecureString $v.value -AsPlainText -Force } }
    if ($kvGd.Count) { Pass "Key Vault $kvName holds the GoDaddy credential ($(($kvGd.Keys | Sort-Object) -join ', '))" }
    else { Log "      Key Vault $kvName has no GoDaddy credential yet; using vault '$Vault'$(if ($Apply) { ' and copying it to the Key Vault' })" }
}

# ---------------- GoDaddy ----------------
# Preferred: a GoDaddy Personal Access Token with only the DNS scopes, with an expiry date (vault secret godaddy-pat,
# metadata "expires" so the c360 Secrets page shows it). Fallback: a Classic key/secret pair already in the vault.
$gdPat = $kvGd[$GdPatName] ?? (VaultGet $GdPatName)
$gdKey = $kvGd[$GdKeyName] ?? (VaultGet $GdKeyName); $gdSecret = $kvGd[$GdSecretName] ?? (VaultGet $GdSecretName)
$haveCred = $gdPat -or ($gdKey -and $gdSecret)
if ((-not $haveCred -or $NewGoDaddyKey) -and -not ($Renew -or $CheckOnly)) {
    if (-not $UsePat) {
        Log "Paste the GoDaddy Classic API key at the hidden prompts (Production key from developer.godaddy.com/keys)." Yellow
        $k = Read-Host 'GoDaddy API Key' -AsSecureString
        $s = Read-Host 'GoDaddy API Secret' -AsSecureString
        if (-not (Plain $k) -or -not (Plain $s)) { throw 'Empty GoDaddy key or secret; nothing stored.' }
        # Classic keys never expire: record when it was stored so the Secrets page shows its age for rotation.
        $md = @{ created = (Get-Date).ToString('yyyy-MM-dd'); replaceHow = 'yearly: new key at developer.godaddy.com/keys, then -NewGoDaddyKey' }
        foreach ($pair in @(@($GdKeyName, $k), @($GdSecretName, $s))) {
            try { Set-Secret -Vault $Vault -Name $pair[0] -Secret $pair[1] -Metadata $md } catch { Set-Secret -Vault $Vault -Name $pair[0] -Secret $pair[1] }
        }
        $gdKey = $k; $gdSecret = $s; $gdPat = $null
        try { Remove-Secret -Vault $Vault -Name $GdPatName -ErrorAction Stop } catch {}
        Did "GoDaddy Classic key stored in vault '$Vault' as $GdKeyName / $GdSecretName"
    } else {
        Log "Paste the GoDaddy Personal Access Token at the hidden prompt (scopes domains.domain:read + domains.dns:update)." Yellow
        $tok = Read-Host 'GoDaddy Personal Access Token' -AsSecureString
        if (-not (Plain $tok)) { throw 'Empty token; nothing stored.' }
        $exp = $null
        while (-not $exp) {
            $in = Read-Host 'Token expiry date shown by GoDaddy (yyyy-MM-dd; not secret)'
            $exp = try { [datetime]::ParseExact($in.Trim(), 'yyyy-MM-dd', [cultureinfo]::InvariantCulture) } catch { Write-Host 'Use yyyy-MM-dd, for example 2027-11-16' -ForegroundColor Yellow; $null }
        }
        $md = @{ expires = $exp.ToString('yyyy-MM-dd'); created = (Get-Date).ToString('yyyy-MM-dd'); scopes = 'domains.domain:read domains.dns:update' }
        try { Set-Secret -Vault $Vault -Name $GdPatName -Secret $tok -Metadata $md } catch { Set-Secret -Vault $Vault -Name $GdPatName -Secret $tok }
        $gdPat = $tok
        Did "GoDaddy token stored in vault '$Vault' as $GdPatName (expires $($md.expires))"
        if ($gdKey -or $gdSecret) { Warn "the Classic GoDaddy key is also in vault '$Vault' ($GdKeyName/$GdSecretName). It is no longer used: delete it at developer.godaddy.com/keys, then: Remove-Secret -Vault $Vault -Name $GdKeyName; Remove-Secret -Vault $Vault -Name $GdSecretName" }
    }
}
if ($gdPat) {
    $gdHeaders = @{ Authorization = "Bearer $(Plain $gdPat)"; Accept = 'application/json' }
    $gdPlugin = 'GoDaddyV3'
    $gdPluginArgs = @{ GDPAT = ($gdPat -is [securestring] ? $gdPat : (ConvertTo-SecureString (Plain $gdPat) -AsPlainText -Force)) }
    $patInfo = Get-SecretInfo -Vault $Vault -Name $GdPatName -ErrorAction SilentlyContinue
    $patExp = $patInfo.Metadata.expires -as [datetime]
    if ($patExp) {
        $days = [int]($patExp - (Get-Date)).TotalDays
        if ($days -lt 0) { Fail "GoDaddy token expired on $($patExp.ToString('yyyy-MM-dd'))" 'make a new token (same scopes), then run this once with -NewGoDaddyKey' }
        elseif ($days -lt 30) { Warn "GoDaddy token expires in $days days ($($patExp.ToString('yyyy-MM-dd'))): renewals stop then. Make a new one and run with -NewGoDaddyKey" }
        else { Pass "GoDaddy token (DNS scopes only) in vault, expires $($patExp.ToString('yyyy-MM-dd'))" }
    }
} elseif ($gdKey -and $gdSecret) {
    $gdHeaders = @{ Authorization = "sso-key $(Plain $gdKey):$(Plain $gdSecret)"; Accept = 'application/json' }
    $gdPlugin = 'GoDaddy'
    $gdPluginArgs = @{ GDKey = (Plain $gdKey); GDSecretSecure = ($gdSecret -is [securestring] ? $gdSecret : (ConvertTo-SecureString (Plain $gdSecret) -AsPlainText -Force)) }
    $ki = Get-SecretInfo -Vault $Vault -Name $GdKeyName -ErrorAction SilentlyContinue
    $made = $ki.Metadata.created -as [datetime]
    if ($made -and ((Get-Date) - $made).TotalDays -gt 365) { Warn "GoDaddy Classic key is over a year old (stored $($made.ToString('yyyy-MM-dd'))): make a new one, run with -NewGoDaddyKey, then delete the old one at developer.godaddy.com/keys" }
    else { Pass "GoDaddy Classic key in vault$(if ($made) { ", stored $($made.ToString('yyyy-MM-dd'))" })" }
} else { Fail "GoDaddy token missing from vault '$Vault'" 'run this script once without -Renew/-CheckOnly; it prompts for the token'; exit 1 }
if ($kvName -and -not $useSp) {
    $copy = if ($gdPat) { @{ $GdPatName = $gdPat } } else { @{ $GdKeyName = $gdKey; $GdSecretName = $gdSecret } }
    foreach ($n in $copy.Keys) {
        if ($kvGd[$n] -and -not $NewGoDaddyKey) { continue }
        if ($Apply) { Kv PUT "/secrets/$n" @{ value = (Plain $copy[$n]); contentType = 'GoDaddy API credential'; tags = @{ project = 'Project-360'; created = (Get-Date).ToString('yyyy-MM-dd') } } | Out-Null; Did "GoDaddy credential copied to Key Vault $kvName as $n" }
        else { Plan "copy the GoDaddy credential to Key Vault $kvName as $n" }
    }
}
function Gd($method, $path, $body) {
    $p = @{ Method = $method; Uri = "https://api.godaddy.com$path"; Headers = $gdHeaders }
    if ($null -ne $body) { $p.Body = (ConvertTo-Json -InputObject @($body) -Depth 5); $p.ContentType = 'application/json' }
    Invoke-RestMethod @p
}
foreach ($zone in ($targets | ForEach-Object { $_.zone } | Sort-Object -Unique)) {
    try { $d = Gd GET "/v1/domains/$zone"; Pass "GoDaddy API reaches $zone (status $($d.status))" }
    catch {
        $code = $_.Exception.Response.StatusCode.value__
        Fail "GoDaddy API refused $zone (HTTP $code)" ($code -in 401, 403 ? 'use a Production key (not OTE) from developer.godaddy.com/keys (or a token with scopes domains.domain:read + domains.dns:update), then rerun with -NewGoDaddyKey' : 'check the domain is in this GoDaddy account')
        exit 1
    }
}

# ---------------- find the Container Apps ----------------
$subs = if ($SubscriptionId) { @($SubscriptionId) } else { @((ArmCall GET "/subscriptions?api-version=2022-12-01").value | Where-Object state -eq 'Enabled' | ForEach-Object subscriptionId) }
$allApps = @()
foreach ($s in $subs) { $allApps += @((ArmCall GET "/subscriptions/$s/providers/Microsoft.App/containerApps?$AppApi" -NoThrow).value) }
foreach ($t in $targets) {
    $a = $allApps | Where-Object { $_.name -eq $t.app } | Select-Object -First 1
    if ($t.app -eq 'hold') { Log "HOLD  $($t.host): name reserved, not published (no DNS record, certificate or binding until you give it an app name)" Yellow; continue }
    if (-not $a) { Log "SKIP  $($t.host): Container App '$($t.app)' is not deployed in Azure yet; nothing done for it. Run -Apply again once it is." Yellow; continue }
    $t.appId = $a.id
    $t.sub = ($a.id -split '/')[2]
    $t.rg = ($a.id -split '/')[4]
    $t.fqdn = $a.properties.configuration.ingress.fqdn
    $t.envId = $a.properties.managedEnvironmentId ?? $a.properties.environmentId
    $t.external = [bool]$a.properties.configuration.ingress.external
    $envObj = ArmCall GET "$($t.envId)?$AppApi"
    $t.envLocation = $envObj.location
    $t.verifyId = $envObj.properties.customDomainConfiguration.customDomainVerificationId
    $t.envRg = ($t.envId -split '/')[4]
    $bound = @($a.properties.configuration.ingress.customDomains) | Where-Object { $_.name -eq $t.host }
    $t.boundCertId = $bound.certificateId
    if (-not $t.fqdn -or -not $t.external) { Fail "$($t.host): '$($t.app)' has no external ingress" "turn on external ingress for $($t.app) (Container App > Ingress)"; $t.appId = $null; continue }
    Pass "$($t.host): Container App $($t.app) found (resource group $($t.rg), Azure name $($t.fqdn))"
}
$sub = ($targets | Where-Object { $_.appId } | Select-Object -First 1).sub
if (-not $sub) { if ($script:fails) { exit 1 }; Log 'Nothing to do: none of the apps is deployed in Azure yet.' Yellow; exit 0 }

# ---------------- DNS records at GoDaddy ----------------
function GdRecords($zone, $type, $name) { try { @(Gd GET "/v1/domains/$zone/records/$type/$name") } catch { @() } }
$staleChallenges = @{}
foreach ($zone in ($targets | ForEach-Object { $_.zone } | Sort-Object -Unique)) {
    $txt = try { @(Gd GET "/v1/domains/$zone/records/TXT") } catch { @() }
    $old = @($txt | Where-Object { $_.name -like '_acme-challenge*' } | ForEach-Object name | Sort-Object -Unique)
    $staleChallenges[$zone] = $old
    if ($old.Count -and -not $Renew) { Warn "$zone has leftover challenge TXT records: $($old -join ', ') ($(if ($Apply) { 'deleting' } else { '-Apply deletes them' }))" }
}
foreach ($t in $targets | Where-Object { $_.appId }) {
    $cname = GdRecords $t.zone 'CNAME' $t.record
    $asuid = GdRecords $t.zone 'TXT' "asuid.$($t.record)"
    $a = GdRecords $t.zone 'A' $t.record
    $t.cnameOk = ($cname.data -replace '\.$', '') -contains $t.fqdn
    $t.asuidOk = $asuid.data -contains $t.verifyId
    if ($t.cnameOk) { Pass "$($t.host): CNAME -> $($t.fqdn)" }
    elseif ($cname.Count -or $a.Count) { Fail "$($t.host): already has DNS records at GoDaddy ($((@($cname) + @($a) | ForEach-Object { "$($_.type) $($_.data)" }) -join ', ')); not touching them" "delete or change that record yourself at GoDaddy, or pick another host name"; $t.blocked = $true }
    else { if ($Apply) { Gd PUT "/v1/domains/$($t.zone)/records/CNAME/$($t.record)" @(@{ data = $t.fqdn; ttl = 600 }) | Out-Null; Did "$($t.host): CNAME -> $($t.fqdn)"; $t.cnameOk = $true } elseif (-not $useSp) { Plan "add CNAME $($t.host) -> $($t.fqdn)" } else { Fail "$($t.host): CNAME missing" 'run -Apply' } }
    if ($t.asuidOk) { Pass "$($t.host): TXT asuid.$($t.record) matches the environment" }
    elseif (-not $t.blocked) { if ($Apply) { Gd PUT "/v1/domains/$($t.zone)/records/TXT/asuid.$($t.record)" @(@{ data = $t.verifyId; ttl = 600 }) | Out-Null; Did "$($t.host): TXT asuid.$($t.record)"; $t.asuidOk = $true } elseif (-not $useSp) { Plan "add TXT asuid.$($t.record) (Container Apps domain check)" } else { Fail "$($t.host): TXT asuid.$($t.record) missing" 'run -Apply' } }
}
if ($Apply) {
    foreach ($zone in $staleChallenges.Keys) { foreach ($n in $staleChallenges[$zone]) { Gd DELETE "/v1/domains/$zone/records/TXT/$n" | Out-Null; Did "deleted leftover TXT $n.$zone" } }
}

# ---------------- Let's Encrypt (Posh-ACME) ----------------
# EC P-384 (CNSA 1.0, NSA PP-26-4956). An order made with another key type moves to P-384 at its next renewal:
# Set-PAOrder cannot change the key type, so a due renewal of such an order is a new order with the same name.
$LeKeyLength = 'ec-384'
Set-PAServer LE_PROD
$acct = Get-PAAccount
if ($acct) { Pass "Let's Encrypt account $($acct.id) ($($acct.status))" }
elseif ($Apply) { if (-not $Contact) { throw 'No Let''s Encrypt account yet: pass -Contact you@example.com (or set C360_ACME_CONTACT in .env).' }; $acct = New-PAAccount -AcceptTOS -Contact $Contact; Did "Let's Encrypt account $($acct.id)" }
elseif ($useSp) { Fail 'No Let''s Encrypt account in Posh-ACME' 'run -Apply' }
else { Plan "create a Let's Encrypt account ($($Contact ?? 'pass -Contact'))" }

function Get-Issued($h) { try { Get-PACertificate -MainDomain $h -ErrorAction Stop } catch { $null } }
foreach ($t in $targets | Where-Object { $_.appId }) {
    $order = try { Get-PAOrder -MainDomain $t.host -ErrorAction Stop } catch { $null }
    $cert = Get-Issued $t.host
    if ($order -and $order.KeyLength -ne $LeKeyLength) { Log "      $($t.host): order key is $($order.KeyLength); it moves to EC P-384 at its next renewal" }
    if ($cert) { Log "      $($t.host): Posh-ACME has a certificate to $($cert.NotAfter.ToString('yyyy-MM-dd')) (renewal from $(if ($order.RenewAfter) { ([datetime]$order.RenewAfter).ToString('yyyy-MM-dd') } else { '?' }))" }
    $canIssue = $Apply -or $Renew
    if (-not $canIssue) { if (-not $cert) { Plan "issue a Let's Encrypt certificate for $($t.host) (DNS-01 via GoDaddy, EC P-384)" }; $t.cert = $cert; continue }
    if ($t.blocked -or -not $t.cnameOk) { $t.cert = $cert; continue }
    try {
        if (-not $order -or -not $cert) {
            Log "      $($t.host): requesting a certificate from Let's Encrypt (DNS check takes 1-3 minutes)..."
            $cert = New-PACertificate $t.host -Plugin $gdPlugin -PluginArgs $gdPluginArgs -CertKeyLength $LeKeyLength -Force -Verbose:$false
            Did "$($t.host): issued, expires $($cert.NotAfter.ToString('yyyy-MM-dd'))"
        } elseif ($order.KeyLength -ne $LeKeyLength -and ($Force -or -not $order.RenewAfter -or (Get-Date) -ge [datetime]$order.RenewAfter)) {
            Log "      $($t.host): renewal due, key is $($order.KeyLength): new order on EC P-384 (DNS check takes 1-3 minutes)..."
            $cert = New-PACertificate $t.host -Plugin $gdPlugin -PluginArgs $gdPluginArgs -CertKeyLength $LeKeyLength -Force -Verbose:$false
            Did "$($t.host): renewed on EC P-384, expires $($cert.NotAfter.ToString('yyyy-MM-dd'))"
        } else {
            Set-PAOrder -MainDomain $t.host -Plugin $gdPlugin -PluginArgs $gdPluginArgs | Out-Null   # current token / plugin
            $new = Submit-Renewal -MainDomain $t.host -Force:$Force -WarningAction SilentlyContinue
            if ($new) { $cert = $new; Did "$($t.host): renewed, expires $($cert.NotAfter.ToString('yyyy-MM-dd'))" }
            else { Log "      $($t.host): not due for renewal" }
            $cert = Get-Issued $t.host
        }
    } catch { Fail "$($t.host): Let's Encrypt order failed: $($_.Exception.Message)" 'rerun in 10 minutes; if it fails again send this FAIL line'; continue }
    $t.cert = $cert
}

# ---------------- Azure: app registration + role (first -Apply) ----------------
if ($Apply) {
    $app = (Graph GET "/applications?`$filter=displayName eq '$AppName'").value | Select-Object -First 1
    if (-not $app) { $app = Graph POST '/applications' @{ displayName = $AppName; signInAudience = 'AzureADMyOrg'; notes = 'c360: uploads Let''s Encrypt certificates to Container Apps environments. Secret in the c360 host vault.' }; Did "app registration $AppName ($($app.appId))" }
    else { Pass "app registration $AppName ($($app.appId))" }
    $spn = (Graph GET "/servicePrincipals?`$filter=appId eq '$($app.appId)'").value | Select-Object -First 1
    if (-not $spn) { $spn = Graph POST '/servicePrincipals' @{ appId = $app.appId }; Did 'service principal created'; Start-Sleep -Seconds 20 }
    if (-not (VaultGet $SecretName) -or $NewSecret) {
        $end = (Get-Date).ToUniversalTime().AddMonths(12)
        $pw = Graph POST "/applications/$($app.id)/addPassword" @{ passwordCredential = @{ displayName = "c360 $env:COMPUTERNAME $(Get-Date -Format yyyy-MM-dd)"; endDateTime = $end.ToString('o') } }
        $sec = ConvertTo-SecureString $pw.secretText -AsPlainText -Force; $pw = $null
        try { Set-Secret -Vault $Vault -Name $SecretName -Secret $sec -Metadata @{ appId = $app.appId; expires = $end.ToString('yyyy-MM-dd') } } catch { Set-Secret -Vault $Vault -Name $SecretName -Secret $sec }
        Did "client secret stored in vault '$Vault' as $SecretName (expires $($end.ToString('yyyy-MM-dd')))"
    } else { Pass "client secret already in vault '$Vault'" }

    $actions = @(
        'Microsoft.App/managedEnvironments/read', 'Microsoft.App/managedEnvironments/certificates/read',
        'Microsoft.App/managedEnvironments/certificates/write', 'Microsoft.App/managedEnvironments/certificates/delete',
        'Microsoft.App/managedEnvironments/join/action', 'Microsoft.App/containerApps/read', 'Microsoft.App/containerApps/write',
        'Microsoft.App/locations/*/read', 'Microsoft.App/operations/read', 'Microsoft.Resources/subscriptions/resourceGroups/read')
    $roleFilter = [uri]::EscapeDataString("roleName eq '$RoleName'")
    $role = (ArmCall GET "/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions?`$filter=$roleFilter&$AuthApi").value | Select-Object -First 1
    $roleGuid = $role ? $role.name : [guid]::NewGuid().ToString()
    $role = ArmCall PUT "/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions/$($roleGuid)?$AuthApi" @{ properties = @{
        roleName = $RoleName; type = 'CustomRole'; description = 'c360: upload TLS certificates to Container Apps environments and bind host names. No listSecrets.'
        permissions = @(@{ actions = $actions; notActions = @() }); assignableScopes = @("/subscriptions/$sub") } }
    Did "custom role '$RoleName'"
    $scopes = @($targets | Where-Object { $_.appId } | ForEach-Object { "/subscriptions/$($_.sub)/resourceGroups/$($_.rg)"; "/subscriptions/$($_.sub)/resourceGroups/$($_.envRg)" } | Sort-Object -Unique)
    foreach ($scope in $scopes) {
        $have = (ArmCall GET "$scope/providers/Microsoft.Authorization/roleAssignments?`$filter=$([uri]::EscapeDataString("principalId eq '$($spn.id)'"))&$AuthApi").value | Where-Object { $_.properties.roleDefinitionId -like "*$roleGuid" }
        if ($have) { Pass "role assigned on $scope"; continue }
        for ($i = 1; ; $i++) {
            try { ArmCall PUT "$scope/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid())?$AuthApi" @{ properties = @{ roleDefinitionId = $role.id; principalId = $spn.id; principalType = 'ServicePrincipal' } } | Out-Null; Did "role assigned on $scope"; break }
            catch { if ($i -ge 6 -or $_.Exception.Message -notmatch 'PrincipalNotFound|does not exist') { throw }; Start-Sleep -Seconds 15 }
        }
    }
    if ($kvName) {
        $kvRes = (ArmCall GET "/subscriptions/$sub/resources?`$filter=$([uri]::EscapeDataString("resourceType eq 'Microsoft.KeyVault/vaults' and name eq '$kvName'"))&api-version=2021-04-01").value | Select-Object -First 1
        if (-not $kvRes) { Fail "Key Vault $kvName not found in subscription $sub" 'create it first (New-Project360KeyVault.ps1 -Apply) or leave out -KeyVault' }
        else {
            # read the GoDaddy secret; import certificates (no other rights)
            foreach ($rid in '4633458b-17de-408a-b874-0445c86b69e6', 'a4417e6f-fecd-4de8-b567-7b0420556985') {
                $have = (ArmCall GET "$($kvRes.id)/providers/Microsoft.Authorization/roleAssignments?`$filter=$([uri]::EscapeDataString("principalId eq '$($spn.id)'"))&$AuthApi").value | Where-Object { $_.properties.roleDefinitionId -like "*$rid" }
                if ($have) { continue }
                ArmCall PUT "$($kvRes.id)/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid())?$AuthApi" @{ properties = @{ roleDefinitionId = "/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions/$rid"; principalId = $spn.id; principalType = 'ServicePrincipal' } } | Out-Null
            }
            Pass "$AppName can read secrets and import certificates in Key Vault $kvName"
        }
    }
    $state = @{ tenantId = $TenantId; subscriptionId = $sub; clientId = $app.appId; keyVault = $kvName; hosts = @($targets | ForEach-Object { @{ host = $_.host; app = $_.app } }) }
    New-Item -ItemType Directory -Force (Split-Path $stateFile) | Out-Null
    $state | ConvertTo-Json -Depth 5 | Set-Content $stateFile -Encoding utf8
    Did "settings saved to config/public-tls.json"
}

# ---------------- upload + bind ----------------
foreach ($t in $targets | Where-Object { $_.appId -and $_.cert }) {
    $certs = @((ArmCall GET "$($t.envId)/certificates?$AppApi").value)
    $current = $certs | Where-Object { $_.properties.thumbprint -eq $t.cert.Thumbprint } | Select-Object -First 1
    $boundOk = $current -and $t.boundCertId -eq $current.id
    if ($boundOk) { Pass "$($t.host): Azure serves the newest certificate (to $($t.cert.NotAfter.ToString('yyyy-MM-dd')))" }
    elseif (-not ($Apply -or $Renew)) { if ($useSp) { Fail "$($t.host): Azure does not serve the newest certificate yet" 'run -Renew' } else { Plan "upload the certificate to the environment and bind $($t.host)" } }
    elseif (-not $t.asuidOk) { Fail "$($t.host): cannot bind yet, TXT asuid.$($t.record) missing" 'run -Apply' }
    else {
        if (-not $current) {
            # PFX with our own one-time password: leaf + key + intermediates from the Posh-ACME PEM files
            $pfxPass = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
            $col = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            [void]$col.Add([Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($t.cert.CertFile, $t.cert.KeyFile))
            $col.ImportFromPemFile($t.cert.ChainFile)
            $pfx = $col.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pfxPass)
            $name = ('le-' + ($t.host -replace '[^a-z0-9]', '-') + '-' + $t.cert.NotAfter.ToString('yyyyMMdd'))
            if ($name.Length -gt 60) { $name = $name.Substring($name.Length - 60).TrimStart('-') }
            $current = ArmCall PUT "$($t.envId)/certificates/$($name)?$AppApi" @{ location = $t.envLocation; properties = @{ password = $pfxPass; value = [Convert]::ToBase64String($pfx) } }
            $pfx = $null; $pfxPass = $null
            Did "$($t.host): certificate uploaded as $name"
        }
        $app = ArmCall GET "$($t.appId)?$AppApi"
        $domains = @(@($app.properties.configuration.ingress.customDomains) | Where-Object { $_ -and $_.name -ne $t.host } | ForEach-Object { @{ name = $_.name; bindingType = $_.bindingType; certificateId = $_.certificateId } })
        $domains += @{ name = $t.host; bindingType = 'SniEnabled'; certificateId = $current.id }
        for ($i = 1; ; $i++) {
            try { ArmCall PATCH "$($t.appId)?$AppApi" @{ properties = @{ configuration = @{ ingress = @{ customDomains = $domains } } } } | Out-Null; break }
            catch { if ($i -ge 4) { Fail "$($t.host): bind refused: $($_.Exception.Message)" 'new DNS records can take up to an hour to reach Azure; run -Apply again in 30 minutes'; break }; Log "      $($t.host): Azure cannot see the DNS records yet, retrying in 2 minutes ($i/3)..."; Start-Sleep -Seconds 120 }
        }
        $check = ArmCall GET "$($t.appId)?$AppApi"
        if ((@($check.properties.configuration.ingress.customDomains) | Where-Object { $_.name -eq $t.host }).certificateId -eq $current.id) { Did "$($t.host): bound (SNI)"; $t.boundCertId = $current.id }
        else { Fail "$($t.host): bind did not stick" 'rerun; if it fails again send this FAIL line' }
        # old copies of this host's certificate, no longer bound anywhere
        $inUse = @(@($check.properties.configuration.ingress.customDomains).certificateId)
        $slug = 'le-' + ($t.host -replace '[^a-z0-9]', '-') + '-'
        foreach ($old in $certs | Where-Object { $_.name -like "$slug*" } | Where-Object { $_.id -ne $current.id -and $inUse -notcontains $_.id }) {
            ArmCall DELETE "$($old.id)?$AppApi" -NoThrow | Out-Null; Did "$($t.host): removed old certificate $($old.name)"
        }
    }
}

# Key Vault key_props for a certificate's own key (kty + curve or size), so the import policy matches the PFX.
function KvKeyProps([Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    $ec = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert)
    if ($ec) {
        $oid = $ec.ExportParameters($false).Curve.Oid
        $crv = switch -Regex ("$($oid.Value) $($oid.FriendlyName)") {
            '1\.2\.840\.10045\.3\.1\.7|P256|nistP256' { 'P-256'; break }
            '1\.3\.132\.0\.34|P384|nistP384' { 'P-384'; break }
            '1\.3\.132\.0\.35|P521|nistP521' { 'P-521'; break }
            default { throw "unsupported EC curve $($oid.FriendlyName) ($($oid.Value))" }
        }
        return @{ exportable = $true; kty = 'EC'; crv = $crv; reuse_key = $false }
    }
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
    if ($rsa) { return @{ exportable = $true; kty = 'RSA'; key_size = $rsa.ExportParameters($false).Modulus.Length * 8; reuse_key = $false } }
    throw 'the certificate key is neither EC nor RSA'
}

# ---------------- Key Vault copy of each certificate ----------------
if ($kvName) {
    foreach ($t in $targets | Where-Object { $_.cert }) {
        $kvCertName = 'le-' + ($t.host -replace '[^a-z0-9]', '-')
        $have = Kv GET "/certificates/$kvCertName" -NoThrow
        $haveThumb = if ($have.x5t) { -join ([Convert]::FromBase64String(($have.x5t.Replace('-', '+').Replace('_', '/') + '==').Substring(0, 28)) | ForEach-Object { $_.ToString('X2') }) }
        if ($haveThumb -eq $t.cert.Thumbprint) { Pass "$($t.host): Key Vault $kvName has the current certificate ($kvCertName)"; continue }
        if (-not ($Apply -or $Renew)) { Plan "import the $($t.host) certificate into Key Vault $kvName as $kvCertName"; continue }
        try {
            $pp = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
            $col = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($t.cert.CertFile, $t.cert.KeyFile)
            [void]$col.Add($leaf)
            $col.ImportFromPemFile($t.cert.ChainFile)
            # The import policy must name the certificate's own key type: Key Vault assumes RSA when it is left out and
            # refuses an EC key (HTTP 409 "Expected key type is 'EC' but was 'RSA'"). Posh-ACME makes EC P-256 keys by default.
            $keyProps = KvKeyProps $leaf
            $b64 = [Convert]::ToBase64String($col.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pp))
            Kv POST "/certificates/$kvCertName/import" @{ value = $b64; pwd = $pp; policy = @{ secret_props = @{ contentType = 'application/x-pkcs12' }; key_props = $keyProps }; tags = @{ project = 'Project-360'; host = $t.host; issuer = 'Lets Encrypt' } } | Out-Null
            $b64 = $null; $pp = $null
            Did "$($t.host): certificate imported into Key Vault $kvName as $kvCertName"
        } catch {
            $msg = $_.Exception.Message
            $fix = if ($msg -match 'HTTP 40[13]\b') { "check the account running this has 'Key Vault Certificates Officer' on $kvName (run -Apply)" }
                   elseif ($msg -match 'HTTP 409\b' -and $msg -match 'key type') { 'the import policy key type does not match the certificate key; send this FAIL line' }
                   elseif ($msg -match 'HTTP 409\b') { "a deleted certificate named $kvCertName may still be in soft delete; purge or recover it in the portal (Key vaults > $kvName > Certificates > Manage deleted certificates), then rerun" }
                   else { 'rerun; if it fails again send this FAIL line' }
            Fail "$($t.host): Key Vault import failed: $msg" $fix
        }
    }
}

# ---------------- Entra sign-in redirect URIs (first -Apply / dry run) ----------------
if (-not $useSp) {
    foreach ($t in $targets | Where-Object { $_.fqdn }) {
        $apps = @()
        try { $apps = @((Graph GET "/applications?`$select=id,displayName,web,spa&`$top=999").value) } catch { Warn "cannot read app registrations ($($_.Exception.Message)); add https://$($t.host)/... redirect URIs yourself if the app has sign-in"; break }
        foreach ($ar in $apps) {
            foreach ($kind in 'web', 'spa') {
                $uris = @($ar.$kind.redirectUris)
                $want = @($uris | Where-Object { $_ -like "https://$($t.fqdn)/*" -or $_ -eq "https://$($t.fqdn)" } | ForEach-Object { $_.Replace($t.fqdn, $t.host) })
                $missing = @($want | Where-Object { $uris -notcontains $_ })
                if (-not $want.Count) { continue }
                if (-not $missing.Count) { Pass "$($t.host): sign-in app '$($ar.displayName)' has the new redirect URI(s)"; continue }
                if ($Apply) { Graph PATCH "/applications/$($ar.id)" @{ $kind = @{ redirectUris = @($uris + $missing) } } | Out-Null; Did "$($t.host): added $($missing -join ', ') to '$($ar.displayName)' ($kind)" }
                else { Plan "add redirect URI(s) $($missing -join ', ') to app registration '$($ar.displayName)'" }
            }
        }
    }
}

# ---------------- scheduled task ----------------
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($Apply) {
    $pwsh = (Get-Process -Id $PID).Path
    $arg = "-NoProfile -NonInteractive -File `"$(Join-Path $Repo 'tools\Invoke-C360PublicTls.ps1')`" -Renew"
    . (Join-Path $PSScriptRoot 'C360.TaskAction.ps1')   # conhost --headless: no console window on the desktop
    $action = New-C360TaskAction -Execute $pwsh -Argument $arg -WorkingDirectory $Repo
    $trigger = New-ScheduledTaskTrigger -Daily -At '03:17'
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Description 'c360: renew Let''s Encrypt certificates for public Container Apps and rebind them' -Force | Out-Null
    Did "scheduled task '$TaskName' (daily 03:17, also catches up after the PC was off)"
} elseif (-not $Renew) {
    if ($task) { $i = Get-ScheduledTaskInfo -TaskName $TaskName; $r = $i.LastTaskResult; if ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000 -and $r -ne 0) { Fail "scheduled task '$TaskName' last run $($i.LastRunTime) returned $r" "see $logFile" } else { Pass "scheduled task '$TaskName' (last run $($i.LastRunTime), next $($i.NextRunTime))" } }
    elseif ($useSp) { Fail "scheduled task '$TaskName' missing" 'run -Apply' }
    else { Plan "register scheduled task '$TaskName' (daily 03:17, -Renew)" }
}

# ---------------- live check: what does the internet see? ----------------
foreach ($t in $targets | Where-Object { $_.appId -and $_.boundCertId }) {
    try {
        $tcp = [Net.Sockets.TcpClient]::new(); $tcp.ConnectAsync($t.host, 443).Wait(10000) | Out-Null
        if (-not $tcp.Connected) { throw 'no connection on port 443 within 10 s' }
        $ssl = [Net.Security.SslStream]::new($tcp.GetStream(), $false, { $true })
        $ssl.AuthenticateAsClient($t.host)
        $rc = [Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
        $ssl.Dispose(); $tcp.Dispose()
        if ($rc.Issuer -match "Let's Encrypt" -and $rc.NotAfter -gt (Get-Date).AddDays(7)) { Pass "$($t.host): https serves Let's Encrypt ($($rc.GetNameInfo('SimpleName', $true))), valid to $($rc.NotAfter.ToString('yyyy-MM-dd'))" }
        else { Warn "$($t.host): https serves '$($rc.Issuer)' to $($rc.NotAfter.ToString('yyyy-MM-dd')); right after binding DNS can take up to an hour, run -CheckOnly later" }
    } catch { Warn "$($t.host): https check from here failed ($($_.Exception.InnerException.Message ?? $_.Exception.Message)); new DNS names can take up to an hour; if the app only allows certain IPs, this PC may not be one of them" }
}

Log ''
if ($script:fails) { Log "RESULT: $($script:fails) FAIL" Red; exit 1 }
Log ("RESULT: all PASS" + $(if ($mode -eq 'DRYRUN') { '. Nothing was changed in Azure or DNS. Run again with -Apply to do the WOULD lines.' } else { '' })) Green
