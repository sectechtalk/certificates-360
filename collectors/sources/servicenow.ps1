# ServiceNow "Certificate Revocation" requests (catalog items, sc_req_item), READ-ONLY: one GET to the Table API (retried up to 3 times on 5xx or timeout).
# Nothing is created, updated or commented in ServiceNow, and nothing is revoked anywhere. c360 matches each request
# to its certificate by serial number and shows the blast radius and, once the CA has revoked it, the proof.
#
# Runs on the Docker host (the scheduled task "c360 windows collector"), because the login lives in the host's
# SecretManagement vault: secret 'servicenow' (a PSCredential whose metadata Url is https://<instance>.service-now.com),
# the same secret the pki-lab ServiceNow scripts use. Never printed or logged.
#
# Config (servicenow in the collector config, all optional):
#   "servicenow": { "catalogItem": "Certificate Revocation", "secretName": "servicenow", "secretVault": "pkilab", "max": 200 }
param($Config)
$item = $Config.catalogItem ?? 'Certificate Revocation'
$secretName = $Config.secretName ?? 'servicenow'
$max = [math]::Min([int]($Config.max ?? 200), 1000)
# Vaults to look in, first hit wins: servicenow.secretVault in the config, the c360 vault name from the environment or
# the repo's .env file, then 'c360', then 'pkilab' (where the pki-lab ServiceNow scripts keep the same login).
$vaults = @($Config.secretVault, $env:C360_SECRET_VAULT)
$dotenv = Join-Path (Split-Path -Parent $PSScriptRoot) '..' '.env'
if (Test-Path $dotenv) { $m = Select-String -Path $dotenv -Pattern '^\s*C360_SECRET_VAULT\s*=\s*([^#\s]+)' | Select-Object -First 1; if ($m) { $vaults += $m.Matches[0].Groups[1].Value.Trim('"') } }
$vaults = @($vaults + 'c360', 'pkilab' | Where-Object { $_ } | Select-Object -Unique)

if (-not (Get-Command Get-SecretInfo -ErrorAction SilentlyContinue)) { throw 'Microsoft.PowerShell.SecretManagement is not installed on this computer' }
$vault = $null; $info = $null
$known = @(Get-SecretVault -ErrorAction SilentlyContinue | ForEach-Object Name)
$problems = @()
foreach ($v in $vaults | Where-Object { $_ -in $known }) {
    # A locked vault (SecretStore with a password) throws here when run non-interactively, as the scheduled task does.
    try { $info = Get-SecretInfo -Vault $v -Name $secretName -ErrorAction Stop | Select-Object -First 1 }
    catch { $problems += "vault '$v': $($_.Exception.Message)"; continue }
    if ($info) { $vault = $v; break }
}
if (-not $info) { return @{ collector = 'servicenow'; certificates = @(); keys = @(); requests = @(); errors = @("no '$secretName' secret found in vault(s) $(@($vaults | Where-Object { $_ -in $known }) -join ', ') on this computer$(if ($problems) { ': ' + ($problems -join '; ') } else { ' (ServiceNow not configured)' })") } }
$url = "$($info.Metadata.Url)".TrimEnd('/')
if ($url -notmatch '^https://[a-z0-9-]+\.service-now\.com$') { throw "secret '$secretName' metadata Url must be https://<instance>.service-now.com" }
$cred = Get-Secret -Vault $vault -Name $secretName -ErrorAction Stop
$pair = "$($cred.UserName):$($cred.GetNetworkCredential().Password)"
$headers = @{ Accept = 'application/json'; Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair)) }
$pair = $null; $cred = $null

$fields = 'sys_id,number,state,priority,opened_at,opened_by,short_description,variables.ca,variables.serial_number,variables.reason_code,variables.justification'
$q = [uri]::EscapeDataString("cat_item.name=$item^ORDERBYDESCopened_at")
$uri = "$url/api/now/table/sc_req_item?sysparm_query=$q&sysparm_display_value=true&sysparm_fields=$fields&sysparm_limit=$max"
# A developer instance answers an occasional HTTP 500/502/503/504 (or times out, or sends its HTML wake-up page)
# even while the portal shows it Online. Retry those up to 3 times (waits 10 s, 30 s, 60 s) before giving up, so one
# bad answer does not fail the whole read. A refused login (401/403) or any other 4xx is never retried.
$waits = 10, 30, 60
$res = $null; $lastErr = $null; $tries = 0
for ($try = 0; $try -le $waits.Count; $try++) {
    if ($try) { Start-Sleep -Seconds $waits[$try - 1] }
    $tries++
    try {
        $res = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -TimeoutSec 60 -MaximumRedirection 0
        $lastErr = $null
        if ($res -is [string] -or -not $res.PSObject.Properties['result']) { $res = $null; $lastErr = 'nojson'; continue }
        break
    } catch {
        $lastErr = $_
        $c = $_.Exception.Response.StatusCode.value__
        if ($c -and $c -lt 500 -and $c -notin 302, 307, 408, 429) { break }
    }
}
if ($lastErr -eq 'nojson') { $headers = $null; throw "ServiceNow did not return JSON from $url after $tries tries (a developer instance that is asleep does this: wake it at developer.servicenow.com)" }
try { if ($lastErr) { throw $lastErr } }
catch {
    $code = $_.Exception.Response.StatusCode.value__
    # What ServiceNow said (its JSON error message, or an HTML page title), shortened; never the request or headers.
    $body = "$($_.ErrorDetails.Message)"; $said = ''
    try { $e = ($body | ConvertFrom-Json -ErrorAction Stop).error; $said = (@($e.message, $e.detail) | Where-Object { $_ }) -join ': ' }
    catch { if ($body -match '<title>([^<]{1,120})</title>') { $said = "HTML page '$($Matches[1].Trim())'" } }
    $said = ($said -replace '[\x00-\x1f\x7f]', ' ').Trim(); if ($said.Length -gt 200) { $said = $said.Substring(0, 200) }
    $hint = if ($code -in 401, 403) { ': the stored login was refused' }
            elseif ($code -ge 500 -or $code -in 302, 307) { ' (a developer instance that is asleep or waking does this: open it in a browser or wake it at developer.servicenow.com, then run the collector again)' }
    throw "ServiceNow GET failed$(if ($code) { " (HTTP $code)" })$(if ($code -ge 500 -or -not $code) { " after $tries tries" })$(if ($said) { ": $said" })$hint"
}
finally { $headers = $null }

function Text($v, [int]$n = 400) {
    if ($null -ne $v -and $v -isnot [string] -and $v.PSObject.Properties['display_value']) { $v = $v.display_value }
    ("$v" -replace '[\x00-\x1f\x7f]', ' ').Trim() | ForEach-Object { if ($_.Length -gt $n) { $_.Substring(0, $n) } else { $_ } }
}
$requests = foreach ($r in @($res.result)) {
    $sys = (Text $r.sys_id 64).ToLower()
    if ($sys -notmatch '^[0-9a-f]{32}$') { continue }
    [ordered]@{
        sysId = $sys; number = Text $r.number 40; state = Text $r.state 60; priority = Text $r.priority 60
        openedAt = Text $r.opened_at 40; openedBy = Text $r.opened_by 200; shortDescription = Text $r.short_description
        ca = Text $r.'variables.ca'; serialNumber = Text $r.'variables.serial_number' 200
        reasonCode = Text $r.'variables.reason_code' 100; justification = Text $r.'variables.justification' 2000
        link = "$url/sc_req_item.do?sys_id=$sys"
    }
}
@{ collector = 'servicenow'; certificates = @(); keys = @(); requests = @($requests); errors = @() }
