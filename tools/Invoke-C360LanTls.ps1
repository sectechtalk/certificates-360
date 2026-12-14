#requires -Version 7.0
<#
.SYNOPSIS
  A trusted https certificate for c360 itself on your LAN: a Let's Encrypt certificate for a name in your public DNS
  zone that points at the Docker host's LAN address. Dry run by default (checks only); -Apply sets it up and issues;
  -Renew is what the daily scheduled task runs.
.DESCRIPTION
  Microsoft sign-in returns only to https:// addresses (or http://localhost), so people on other computers need c360
  on https with a certificate their browsers already trust. Let's Encrypt is trusted everywhere, needs no import on
  any computer, and with a DNS-01 challenge c360 never has to be reachable from the internet.
  Run it yourself on the c360 Docker host in PowerShell 7, in the c360 folder's tools. Nothing secret is printed.
    1. GoDaddy DNS: an A record <HostName> -> <Address> (your LAN address; only computers on that LAN can connect).
       It refuses to change an existing A or CNAME record that points somewhere else, except its own record when c360
       moved to another Docker host (the record still holds the address the last -Apply saved in config/lan-tls.json). The record is public DNS, so the
       name and the private address are visible to anyone who looks it up; nothing else about the network is.
    2. Let's Encrypt certificate (EC P-384) through Posh-ACME with the GoDaddy DNS plugin (the same GoDaddy credential
       and Let's Encrypt account as tools/Invoke-C360PublicTls.ps1, read from the SecretManagement vault). Posh-ACME
       keeps its state in its normal folder, which c360 already reads, so the certificate also shows on the Expiry page.
    3. Copies it to C360_TLS_DIR (default local\tls) as cert.pem (with chain) and key.pem (readable by you, SYSTEM and
       Administrators only). c360 starts https on port 3443 within a minute and loads renewed certificates by itself.
    4. Scheduled task "c360 LAN TLS renewal" (daily 03:47, runs -Renew as you): renews about 30 days before expiry and
       copies the new files. Settings in config/lan-tls.json (gitignored). Log: local/lan-tls.log.
  Then run tools/Register-C360SignIn.ps1 -PublicUrl https://<HostName>:3443 -Apply, so sign-in returns there.
  Your router must not filter public names that resolve to private addresses (DNS rebinding protection); the check
  "this computer resolves <HostName>" tells you.
  Moving c360 to another name: run -Apply with the new -HostName. After the new certificate is in place it deletes the
  old name's A record (only when it still points to this computer's -Address) and its Posh-ACME order, so the old
  name is free for something else, and saves the new name for the renewal task.
.EXAMPLE
  pwsh -File .\tools\Invoke-C360LanTls.ps1 -HostName c360.example.com -Address 192.0.2.10            # checks only
  pwsh -File .\tools\Invoke-C360LanTls.ps1 -HostName c360.example.com -Address 192.0.2.10 -Apply
  pwsh -File .\tools\Invoke-C360LanTls.ps1 -CheckOnly                                                 # later
  pwsh -File .\tools\Invoke-C360LanTls.ps1 -HostName c360-lan.example.com -Apply                       # move to a new name
#>
[CmdletBinding()]
param(
    [string]$HostName,                # saved after -Apply
    [string]$Address,                 # LAN IPv4 address of the Docker host; saved after -Apply
    [switch]$Apply,
    [switch]$Renew,
    [switch]$CheckOnly,
    [switch]$Force,                   # with -Renew: renew even when not due
    [int]$Port = 3443,
    [string]$Contact,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$Vault,
    [string]$TaskName = 'c360 LAN TLS renewal'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'C360.LocalModules.ps1')   # modules on this computer before OneDrive copies
$MinPoshAcme = [version]'4.34.0'
$GdKeyName = 'godaddy-api-key'; $GdSecretName = 'godaddy-api-secret'; $GdPatName = 'godaddy-pat'
$stateFile = Join-Path $Repo 'config/lan-tls.json'
$logFile = Join-Path $Repo 'local/lan-tls.log'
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
$HostName = ($HostName ? $HostName : $state.hostName)
$Address = ($Address ? $Address : $state.address)
if (-not $HostName -or -not $Address) { throw 'First run: -HostName <name in your DNS zone> -Address <LAN IPv4 address of this computer> (saved after -Apply).' }
$HostName = $HostName.Trim().TrimEnd('.').ToLower()
if ($HostName -notmatch '^([a-z0-9-]+\.)+[a-z]{2,}$') { throw "-HostName '$HostName' is not a DNS name." }
$labels = $HostName.Split('.')
if ($labels.Count -lt 3) { throw "$HostName : use a sub-domain (c360.example.com), not the zone itself." }
$zone = ($labels[-2..-1] -join '.'); $record = ($labels[0..($labels.Count - 3)] -join '.')
# The name saved by an earlier -Apply, when -HostName now names another one: freed after the new certificate is in place.
$oldHost = if ($state.hostName -and $state.hostName.ToLower() -ne $HostName) { $state.hostName.ToLower() } else { $null }
$oldAddress = $state.address
$ip = $null
if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') { throw "-Address '$Address' is not an IPv4 address." }
$tlsDir = $dotenv.C360_TLS_DIR ? $dotenv.C360_TLS_DIR : 'local/tls'
if (-not [IO.Path]::IsPathRooted($tlsDir)) { $tlsDir = Join-Path $Repo $tlsDir }
$certOut = Join-Path $tlsDir 'cert.pem'; $keyOut = Join-Path $tlsDir 'key.pem'
$url = "https://$($HostName):$Port"
Log "== c360 LAN TLS on $env:COMPUTERNAME ($mode)  $HostName -> $Address, c360 at $url" Cyan
if ($oldHost) { Log "      moving from $oldHost (saved by the last -Apply) to $HostName" Cyan }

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
function Sec($s) { if ($s -is [securestring]) { $s } else { ConvertTo-SecureString (Plain $s) -AsPlainText -Force } }

# ---------------- GoDaddy (credential already stored by Invoke-C360PublicTls.ps1) ----------------
$gdPat = VaultGet $GdPatName
$gdKey = VaultGet $GdKeyName; $gdSecret = VaultGet $GdSecretName
if ($gdPat) {
    $gdHeaders = @{ Authorization = "Bearer $(Plain $gdPat)"; Accept = 'application/json' }
    $gdPlugin = 'GoDaddyV3'; $gdPluginArgs = @{ GDPAT = (Sec $gdPat) }
    Pass "GoDaddy token in vault '$Vault'"
} elseif ($gdKey -and $gdSecret) {
    $gdHeaders = @{ Authorization = "sso-key $(Plain $gdKey):$(Plain $gdSecret)"; Accept = 'application/json' }
    $gdPlugin = 'GoDaddy'; $gdPluginArgs = @{ GDKey = (Plain $gdKey); GDSecretSecure = (Sec $gdSecret) }
    Pass "GoDaddy Classic key in vault '$Vault'"
} else { Fail "No GoDaddy credential in vault '$Vault' ($GdPatName, or $GdKeyName + $GdSecretName)" 'run tools\Invoke-C360PublicTls.ps1 once without -Apply: it asks for the key at a hidden prompt and stores it'; exit 1 }
function Gd($method, $path, $body) {
    $p = @{ Method = $method; Uri = "https://api.godaddy.com$path"; Headers = $gdHeaders }
    if ($null -ne $body) { $p.Body = (ConvertTo-Json -InputObject @($body) -Depth 5); $p.ContentType = 'application/json' }
    Invoke-RestMethod @p
}
function GdRecords($type, $name) { try { @(Gd GET "/v1/domains/$zone/records/$type/$name") } catch { @() } }
try { $d = Gd GET "/v1/domains/$zone"; Pass "GoDaddy API reaches $zone (status $($d.status))" }
catch { Fail "GoDaddy API refused $zone (HTTP $($_.Exception.Response.StatusCode.value__))" 'check the key is a Production key for the account that holds this domain'; exit 1 }

# ---------------- DNS: A record -> LAN address ----------------
$a = GdRecords 'A' $record
$cname = GdRecords 'CNAME' $record
$dnsOk = $false
if ($cname.Count) { Fail "$HostName is a CNAME to $($cname.data -join ', ') at GoDaddy; not touching it" 'delete that CNAME at GoDaddy yourself if this name is free for c360, or pick another -HostName' }
elseif ($a.Count -and ($a.data -contains $Address) -and $a.Count -eq 1) { Pass "DNS: A $HostName -> $Address"; $dnsOk = $true }
elseif ($a.Count -eq 1 -and $oldAddress -and $Address -ne $oldAddress -and ($a.data -contains $oldAddress)) {
    # c360 moved to another Docker host: the record still points at the address saved by the last -Apply (this
    # c360's own record), so it may follow the move. Any other address is left alone (below).
    if ($Apply) { Gd PUT "/v1/domains/$zone/records/A/$record" @(@{ data = $Address; ttl = 600 }) | Out-Null; Did "DNS: moved A $HostName from $oldAddress to $Address (c360 moved host)"; $dnsOk = $true }
    elseif ($Renew -or $CheckOnly) { Fail "DNS: $HostName still points to the old host $oldAddress" 'run -Apply on this host' }
    else { Plan "move DNS A $HostName from $oldAddress (saved by the last -Apply) to $Address" }
}
elseif ($a.Count) { Fail "$HostName already points to $($a.data -join ', ') at GoDaddy; not changing it" 'change that A record at GoDaddy yourself, or pick another -HostName' }
elseif ($Apply) { Gd PUT "/v1/domains/$zone/records/A/$record" @(@{ data = $Address; ttl = 600 }) | Out-Null; Did "DNS: A $HostName -> $Address (public DNS, LAN address)"; $dnsOk = $true }
elseif ($Renew -or $CheckOnly) { Fail "DNS: A record $HostName missing" 'run -Apply' }
else { Plan "add DNS A $HostName -> $Address at GoDaddy" }

# ---------------- Let's Encrypt (Posh-ACME) ----------------
# EC P-384 (CNSA 1.0, NSA PP-26-4956). An order made with another key type moves to P-384 at its next renewal:
# Set-PAOrder cannot change the key type, so a due renewal of such an order is a new order with the same name.
$LeKeyLength = 'ec-384'
Set-PAServer LE_PROD
$acct = Get-PAAccount
if ($acct) { Pass "Let's Encrypt account $($acct.id) ($($acct.status))" }
elseif ($Apply) { if (-not $Contact) { throw 'No Let''s Encrypt account yet: pass -Contact you@example.com (or set C360_ACME_CONTACT in .env).' }; $acct = New-PAAccount -AcceptTOS -Contact $Contact; Did "Let's Encrypt account $($acct.id)" }
elseif ($Renew -or $CheckOnly) { Fail 'No Let''s Encrypt account in Posh-ACME' 'run -Apply' }
else { Plan "create a Let's Encrypt account ($($Contact ?? 'pass -Contact'))" }

function Get-Issued { try { Get-PACertificate -MainDomain $HostName -ErrorAction Stop } catch { $null } }
$order = try { Get-PAOrder -MainDomain $HostName -ErrorAction Stop } catch { $null }
$cert = Get-Issued
if ($order -and $order.KeyLength -ne $LeKeyLength) { Log "      $($HostName): order key is $($order.KeyLength); it moves to EC P-384 at its next renewal" }
if ($cert) { Log "      Posh-ACME has a certificate for $HostName to $($cert.NotAfter.ToString('yyyy-MM-dd')) (renewal from $(if ($order.RenewAfter) { ([datetime]$order.RenewAfter).ToString('yyyy-MM-dd') } else { '?' }))" }
if (($Apply -or $Renew) -and $dnsOk -and $acct) {
    try {
        if (-not $order -or -not $cert) {
            Log "      requesting a certificate for $HostName from Let's Encrypt (DNS check takes 1-3 minutes)..."
            $cert = New-PACertificate $HostName -Plugin $gdPlugin -PluginArgs $gdPluginArgs -CertKeyLength $LeKeyLength -Force -Verbose:$false
            Did "$($HostName): issued, expires $($cert.NotAfter.ToString('yyyy-MM-dd'))"
        } elseif ($order.KeyLength -ne $LeKeyLength -and ($Force -or -not $order.RenewAfter -or (Get-Date) -ge [datetime]$order.RenewAfter)) {
            Log "      $($HostName): renewal due, key is $($order.KeyLength): new order on EC P-384 (DNS check takes 1-3 minutes)..."
            $cert = New-PACertificate $HostName -Plugin $gdPlugin -PluginArgs $gdPluginArgs -CertKeyLength $LeKeyLength -Force -Verbose:$false
            Did "$($HostName): renewed on EC P-384, expires $($cert.NotAfter.ToString('yyyy-MM-dd'))"
        } else {
            Set-PAOrder -MainDomain $HostName -Plugin $gdPlugin -PluginArgs $gdPluginArgs | Out-Null
            $new = Submit-Renewal -MainDomain $HostName -Force:$Force -WarningAction SilentlyContinue
            if ($new) { Did "$($HostName): renewed, expires $($new.NotAfter.ToString('yyyy-MM-dd'))" } else { Log "      $($HostName): not due for renewal" }
            $cert = Get-Issued
        }
    } catch { Fail "Let's Encrypt order failed: $($_.Exception.Message)" 'run again in 10 minutes; if it fails again, send this FAIL line' }
} elseif (-not $cert -and -not ($Apply -or $Renew)) { Plan "issue a Let's Encrypt certificate for $HostName (DNS-01 via GoDaddy, EC P-384)" }

# ---------------- install into C360_TLS_DIR ----------------
function Hash($f) { if (Test-Path $f) { (Get-FileHash $f -Algorithm SHA256).Hash } }
if ($cert -and (Test-Path $cert.FullChainFile) -and (Test-Path $cert.KeyFile)) {
    $same = (Hash $cert.FullChainFile) -eq (Hash $certOut) -and (Hash $cert.KeyFile) -eq (Hash $keyOut)
    if ($same) { Pass "$certOut holds the current certificate (to $($cert.NotAfter.ToString('yyyy-MM-dd')))" }
    elseif ($Apply -or $Renew) {
        New-Item -ItemType Directory -Force $tlsDir | Out-Null
        # key first under a temporary name, then swap both, so c360 never loads a certificate with the wrong key
        Copy-Item -LiteralPath $cert.KeyFile -Destination "$keyOut.new" -Force
        if ($IsWindows) {
            $acl = [System.Security.AccessControl.FileSecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($who in @([System.Security.Principal.WindowsIdentity]::GetCurrent().Name, 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators')) {
                $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($who, 'FullControl', 'Allow'))
            }
            Set-Acl -LiteralPath "$keyOut.new" -AclObject $acl
        }
        Copy-Item -LiteralPath $cert.FullChainFile -Destination "$certOut.new" -Force
        Move-Item -LiteralPath "$keyOut.new" -Destination $keyOut -Force
        Move-Item -LiteralPath "$certOut.new" -Destination $certOut -Force
        Did "copied the certificate to $certOut and its key to $keyOut (c360 loads it within a minute)"
    } else { Plan "copy the certificate to $certOut and key.pem" }
} elseif ($Renew -or $CheckOnly) { Fail "no Let's Encrypt certificate for $HostName in Posh-ACME" 'run -Apply' }
if (Test-Path $certOut) {
    $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certOut)
    $days = [int]($x.NotAfter - (Get-Date)).TotalDays
    $names = ($x.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }) -join ', '
    if ($names -notmatch [regex]::Escape($HostName)) { Fail "$certOut is for '$names', not $HostName" 'run -Apply' }
    elseif ($days -lt 14) { Fail "$certOut expires in $days days ($($x.NotAfter.ToString('yyyy-MM-dd')))" "run -Renew -Force; check $logFile" }
    else { Pass "$certOut is for $HostName, $days days left" }
}

# ---------------- the old name, when moving to a new one ----------------
if ($oldHost -and -not $Renew) {
    $ol = $oldHost.Split('.')
    $oldZone = ($ol[-2..-1] -join '.'); $oldRecord = ($ol[0..($ol.Count - 3)] -join '.')
    $newReady = (Test-Path $certOut) -and ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certOut).Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }) -match [regex]::Escape($HostName)
    $oldA = if ($oldZone -eq $zone) { GdRecords 'A' $oldRecord } else { @() }
    if ($oldZone -ne $zone) { Warn "$oldHost is in another zone ($oldZone); delete its A record there yourself if it is no longer used" }
    elseif (-not $oldA.Count) { Pass "old name $oldHost has no A record (free)" }
    elseif ($oldA.Count -ne 1 -or $oldA.data -notcontains $oldAddress) { Warn "old name $oldHost points to $($oldA.data -join ', '), not this computer's $oldAddress; left alone" }
    elseif ($Apply -and $newReady -and -not $script:fails) {
        Gd DELETE "/v1/domains/$zone/records/A/$oldRecord" $null | Out-Null
        Did "DNS: deleted A $oldHost -> $oldAddress (the name is free for other use)"
    } elseif ($Apply) { Warn "kept A $oldHost -> $oldAddress because $HostName is not ready yet; run -Apply again" }
    else { Plan "delete DNS A $oldHost -> $oldAddress once $HostName has its certificate" }
    $oldOrder = try { Get-PAOrder -MainDomain $oldHost -ErrorAction Stop } catch { $null }
    if ($oldOrder -and $Apply -and $newReady -and -not $script:fails) { Remove-PAOrder -MainDomain $oldHost -Force; Did "removed the Posh-ACME order for $oldHost (no more renewals for it)" }
    elseif ($oldOrder -and -not $Apply) { Plan "remove the Posh-ACME order for $oldHost" }
    if ($Apply -and -not ($newReady -and -not $script:fails)) { $keepOld = $true }
}

# ---------------- scheduled task ----------------
if ($Apply) {
    $pwsh = (Get-Process -Id $PID).Path
    $arg = "-NoProfile -NonInteractive -File `"$(Join-Path $Repo 'tools\Invoke-C360LanTls.ps1')`" -Renew"
    . (Join-Path $PSScriptRoot 'C360.TaskAction.ps1')   # conhost --headless: no console window on the desktop
    $action = New-C360TaskAction -Execute $pwsh -Argument $arg -WorkingDirectory $Repo
    $trigger = New-ScheduledTaskTrigger -Daily -At '03:47'
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Description "c360: renew the Let's Encrypt certificate c360 serves on the LAN ($HostName)" -Force | Out-Null
    Did "scheduled task '$TaskName' (daily 03:47, also catches up after the PC was off)"
    New-Item -ItemType Directory -Force (Split-Path $stateFile) | Out-Null
    if ($keepOld) { Log "      config/lan-tls.json keeps $oldHost until $HostName works; run -Apply -HostName $HostName again" Yellow } else {
    @{ hostName = $HostName; address = $Address; port = $Port } | ConvertTo-Json | Set-Content $stateFile -Encoding utf8NoBOM }
} elseif (-not $Renew) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) { $i = Get-ScheduledTaskInfo -TaskName $TaskName; if ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000 -and $i.LastTaskResult -ne 0) { Fail "scheduled task '$TaskName' last run $($i.LastRunTime) returned $($i.LastTaskResult)" "see $logFile" } else { Pass "scheduled task '$TaskName' (next $($i.NextRunTime))" } }
    elseif ($CheckOnly) { Fail "scheduled task '$TaskName' missing" 'run -Apply' }
    else { Plan "register scheduled task '$TaskName' (daily 03:47, -Renew)" }
}

# ---------------- live checks from this computer ----------------
if (-not $Renew) {
    $res = try { @(Resolve-DnsName -Name $HostName -Type A -DnsOnly -ErrorAction Stop | Where-Object Type -eq 'A' | ForEach-Object IPAddress) } catch { @() }
    if ($res -contains $Address) { Pass "this computer resolves $HostName to $Address" }
    elseif ($dnsOk -or $CheckOnly) { Warn "this computer resolves $HostName to '$($res -join ', ')', not $Address yet (new records take up to 10 minutes; if it stays empty, the router filters public names that point to private addresses: allow $zone in its DNS rebinding setting)" }
    if ((Test-Path $certOut) -and $res -contains $Address) {
        $h = $null
        $lastErr = ''
        for ($i = 0; $i -lt 18 -and -not $h; $i++) { try { $h = Invoke-RestMethod "$url/api/health" -TimeoutSec 5 } catch { $lastErr = $_.Exception.Message; if ($Apply) { Start-Sleep 10 } else { break } } }
        if ($h.ok) { Pass "c360 answers at $url with a trusted certificate" }
        else {
            Fail "c360 does not answer at $url ($lastErr)" 'see the lines below; if c360 started before the certificate existed and still has no https line, run: docker compose up -d --force-recreate (in the c360 folder)'
            # Diagnose here instead of asking for logs: is the port published, is anything listening, what did c360 say about https?
            if (Get-Command docker -ErrorAction SilentlyContinue) {
                $ports = (docker port c360 2>&1 | Out-String).Trim()
                Log "      docker port c360: $(if ($ports) { $ports -replace "`r?`n", '; ' } else { '(nothing published)' })"
                if ($ports -notmatch "^$Port/tcp" -and $ports -notmatch "`n$Port/tcp") { Log "      port $Port is NOT published: compose.yaml must map $Port (git -C `"$Repo`" diff compose.yaml shows local edits), then: docker compose up -d --force-recreate" Red }
                $tlsLines = @(docker logs c360 2>&1 | Select-String -Pattern 'https' | Select-Object -Last 5 | ForEach-Object { "$_".Trim() })
                if ($tlsLines.Count) { $tlsLines | ForEach-Object { Log "      c360 log: $_" } } else { Log '      c360 log has no https line: the container has not seen the certificate yet (it checks every minute), or runs an image older than this script' Yellow }
                $inside = (docker exec c360 sh -c 'ls -l /run/c360-tls 2>&1' 2>&1 | Out-String).Trim()
                Log "      in the container, /run/c360-tls: $($inside -replace "`r?`n", '; ')"
            }
            $tcp = Test-NetConnection -ComputerName 127.0.0.1 -Port $Port -WarningAction SilentlyContinue -InformationLevel Quiet
            Log "      something listens on this computer's port $($Port): $tcp"
        }
    }
}

Log ''
if ($script:fails) { Log "$script:fails FAIL line(s).$(if ($mode -eq 'DRYRUN') { ' Nothing was changed.' })" Red; exit 1 }
if ($mode -eq 'DRYRUN') { Log 'Dry run only. Run again with -Apply.' Yellow }
elseif (-not $Renew) { Log "Next: tools\Register-C360SignIn.ps1 -PublicUrl $url -Apply (sign-in returns to this address)." Cyan }
