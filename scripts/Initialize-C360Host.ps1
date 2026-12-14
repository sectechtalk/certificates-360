#requires -Version 7.0
<#
.SYNOPSIS
  One-time setup of the Docker host for the c360 container. Dry run by default; -Apply makes the changes.
.DESCRIPTION
  Site settings come from .env next to compose.yaml (copy .env.sample). Parameters override them.
  1. The folder of C360_LUNA_PIN_FILE, readable only by you and SYSTEM; writes the Luna Crypto Officer password
     there from SecretManagement (vault C360_SECRET_VAULT, secret luna-co-pin) as the Docker secret file. Never printed.
     Also writes the Entra collector's client secret (secret f360-client-secret in the same vault) to the Docker
     secret file C360_F360_SECRET_FILE (default .\local\secrets\f360-client-secret, same ACL). If the vault has no
     such secret yet, the file is left empty and the entra collector shows the sample tenant. Never printed.
     Same for the commercial CA collectors: secrets digicert-api-key and sectigo-secret go to the Docker secret files
     C360_DIGICERT_HOST_SECRET_FILE / C360_SECTIGO_HOST_SECRET_FILE (empty = that collector stays off). Never printed.
     Same for the AWS and Google Cloud collector keys (vault secrets aws-c360-collector and gcp-c360-collector, files
     C360_AWS_SECRET_FILE / C360_GCP_SECRET_FILE, default .\local\secrets\...): empty until Connect-C360Aws.ps1 /
     Connect-C360Gcp.ps1 has stored a key, and empty means that cloud is off.
  2. Checks the Thales DPoD Linux client folder C360_LUNA_CLIENT_DIR.
  3. Registers a per-user scheduled task "c360 windows collector" (hourly) that runs the collectors a Linux
     container can't: the Windows certificate stores and TPM on this PC, and the read-only ServiceNow revocation
     request import (its login is in this PC's SecretManagement vault), and the secrets inventory (names and locations
     of this user's vault secrets and secret files; never a value). It writes into <repo>\data\inbox.
     C360_SERVICENOW=off in .env leaves ServiceNow out (and removes its last report from data\inbox).
  4. Registers "c360 host tests" (every minute): answers test requests from the dashboard's Certificate test page
     (certutil -verify -urlfetch, machine trust stores). Read-only.
  5. Creates data\inbox, data\csr and data\tests.
.EXAMPLE
  pwsh -NoProfile -File .\scripts\Initialize-C360Host.ps1           # shows what it would do
  pwsh -NoProfile -File .\scripts\Initialize-C360Host.ps1 -Apply
#>
[CmdletBinding()]
param([switch]$Apply, [string]$Repo = (Split-Path -Parent $PSScriptRoot), [string]$PinFile, [string]$LunaLinuxClient,
      [string]$Vault)
$ErrorActionPreference = 'Stop'
# .env: KEY=value lines; a trailing "# comment" is ignored.
$envFile = Join-Path $Repo '.env'
$dotenv = @{}
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) {
        if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') }
    }
} else { Write-Warning "No $envFile. Copy .env.sample to .env and fill it in; defaults are used until then." }
function Resolve-Local($p) { if ([IO.Path]::IsPathRooted($p)) { $p } else { Join-Path $Repo $p } }
$PinFile = Resolve-Local ($PinFile ? $PinFile : ($dotenv.C360_LUNA_PIN_FILE ?? './local/secrets/luna-co-pin'))
$LunaLinuxClient = Resolve-Local ($LunaLinuxClient ? $LunaLinuxClient : ($dotenv.C360_LUNA_CLIENT_DIR ?? './local/luna-client'))
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ?? 'c360')
$SecretDir = Split-Path -Parent $PinFile
$F360SecretFile = Resolve-Local ($dotenv.C360_F360_SECRET_FILE ?? './local/secrets/f360-client-secret')
# Commercial CA collectors (DigiCert CertCentral, Sectigo SCM): vault secret -> Docker secret file. Empty = collector off.
$VendorCaSecrets = @(
    @{ Name = 'digicert-api-key'; File = (Resolve-Local ($dotenv.C360_DIGICERT_HOST_SECRET_FILE ?? './local/secrets/digicert-api-key')); What = 'DigiCert CertCentral collector' }
    @{ Name = 'sectigo-secret';   File = (Resolve-Local ($dotenv.C360_SECTIGO_HOST_SECRET_FILE ?? './local/secrets/sectigo-secret'));   What = 'Sectigo Certificate Manager collector' }
)
function Step($m) { Write-Host ($(if ($Apply) { "[APPLY] " } else { "[DRYRUN] " }) + $m) }

Step "folders $Repo\data\inbox, $Repo\data\csr and $Repo\data\tests"
if ($Apply) { New-Item -ItemType Directory -Force "$Repo\data\inbox", "$Repo\data\csr", "$Repo\data\tests\requests", "$Repo\data\tests\results" | Out-Null }

Step "secret folder $SecretDir (only $env:USERNAME and SYSTEM), file $(Split-Path -Leaf $PinFile) from vault $Vault"
if ($Apply) {
    New-Item -ItemType Directory -Force $SecretDir | Out-Null
    icacls $SecretDir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
    $pin = Get-Secret -Vault $Vault -Name luna-co-pin -AsPlainText -ErrorAction Stop
    if (-not $pin) { throw "luna-co-pin is empty in vault $Vault" }
    [IO.File]::WriteAllText($PinFile, $pin)   # no newline, no output
    $pin = $null
    Write-Host '        written (value not shown)'
}

Step "Entra collector secret file $F360SecretFile from vault $Vault secret f360-client-secret (empty if not there yet)"
if ($Apply) {
    $dir = Split-Path -Parent $F360SecretFile
    New-Item -ItemType Directory -Force $dir | Out-Null
    icacls $dir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
    $f360 = try { Get-Secret -Vault $Vault -Name f360-client-secret -AsPlainText -ErrorAction Stop } catch { $null }
    [IO.File]::WriteAllText($F360SecretFile, "$f360")   # no newline, no output; empty = sample tenant
    Write-Host $(if ($f360) { '        written (value not shown)' } else { '        vault has no f360-client-secret yet: empty file, the Entra page shows the sample tenant' })
    $f360 = $null
}

foreach ($v in $VendorCaSecrets) {
    Step "$($v.What) secret file $($v.File) from vault $Vault secret $($v.Name) (empty if not there yet)"
    if ($Apply) {
        $dir = Split-Path -Parent $v.File
        New-Item -ItemType Directory -Force $dir | Out-Null
        icacls $dir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
        $val = try { Get-Secret -Vault $Vault -Name $v.Name -AsPlainText -ErrorAction Stop } catch { $null }
        [IO.File]::WriteAllText($v.File, "$val")   # no newline, no output; empty = collector off
        Write-Host $(if ($val) { '        written (value not shown)' } else { "        vault has no $($v.Name) yet: empty file, the collector stays off" })
        $val = $null
    }
}

# AWS and Google Cloud collector keys (tools/Connect-C360Aws.ps1 / Connect-C360Gcp.ps1 store them in the vault).
# compose.yaml mounts both files as Docker secrets, so they must exist even when empty (empty = collector off).
foreach ($c in @(@{ Name = 'aws-c360-collector'; Env = 'C360_AWS_SECRET_FILE'; What = 'AWS collector key' }, @{ Name = 'gcp-c360-collector'; Env = 'C360_GCP_SECRET_FILE'; What = 'Google Cloud collector key' })) {
    $file = Resolve-Local ($dotenv[$c.Env] ?? "./local/secrets/$($c.Name)")
    Step "$($c.What) file $file from vault $Vault secret $($c.Name) (empty if not there yet)"
    if ($Apply) {
        $dir = Split-Path -Parent $file
        New-Item -ItemType Directory -Force $dir | Out-Null
        icacls $dir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
        $v = try { Get-Secret -Vault $Vault -Name $c.Name -AsPlainText -ErrorAction Stop } catch { $null }
        [IO.File]::WriteAllText($file, "$v")   # no output; empty = that cloud is not connected
        Write-Host $(if ($v) { '        written (value not shown)' } else { "        vault has no $($c.Name) yet: empty file, that cloud stays off" })
        $v = $null
    }
}

Step "Thales DPoD Linux client at $LunaLinuxClient"
if (Test-Path $LunaLinuxClient) {
    $n = (Get-ChildItem $LunaLinuxClient -Recurse -File -ErrorAction SilentlyContinue | Measure-Object).Count
    Write-Host "        found ($n files)"
} else {
    Write-Warning "        missing. Download the LINUX client for your Luna Cloud HSM service in the DPoD portal and unzip it there. The luna collector reports an error until then."
    if ($Apply) { New-Item -ItemType Directory -Force $LunaLinuxClient | Out-Null }
}

$taskName = 'c360 windows collector'
$pwsh = (Get-Command pwsh).Source
# Every task starts pwsh through conhost.exe --headless, so no console window flashes on the desktop.
. (Join-Path $Repo 'tools\C360.TaskAction.ps1')
# C360_SERVICENOW=off in .env leaves ServiceNow out of the hourly task (for example while the developer instance is
# disconnected) and removes its last report from the inbox, so the Revocations page and the checks stop showing a stale error.
$snOff = "$($dotenv.C360_SERVICENOW)" -match '^(off|false|0|no)$'
$sources = if ($snOff) { 'windows,secrets' } else { 'windows,servicenow,secrets' }
if ($snOff) {
    Step 'ServiceNow is off (C360_SERVICENOW=off in .env): not read; its last report is removed from data\inbox'
    if ($Apply) { Get-ChildItem (Join-Path $Repo 'data\inbox') -Filter 'servicenow-*.json' -File -ErrorAction SilentlyContinue | Remove-Item -Force }
}
$arg = "-NoProfile -NonInteractive -WindowStyle Hidden -File `"$Repo\collectors\Invoke-C360Collect.ps1`" -Source $sources -Inbox `"$Repo\data\inbox`""
Step "scheduled task '$taskName': hourly, as $env:USERNAME, only when signed in, no window: $pwsh $arg"
if ($Apply) {
    $action = New-C360TaskAction -Execute $pwsh -Argument $arg
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Hours 1)
    # -NonInteractive above: a prompt (for example a locked vault asking for its password) fails at once instead of
    # waiting forever in a hidden window. The time limit stops a stuck run so the next hourly run is not skipped.
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Description 'c360: Windows cert stores + TPM, ServiceNow revocation requests, secret names (read-only)' -Force | Out-Null
}

$testTask = 'c360 host tests'
$testArg = "-NoProfile -WindowStyle Hidden -File `"$Repo\tools\Invoke-C360HostTests.ps1`""
# Every 2 minutes: answers a Windows check from the Tests page within 2 minutes without starting PowerShell 1,440 times a day.
Step "scheduled task '$testTask': every 2 minutes, as $env:USERNAME, only when signed in, no window: $pwsh $testArg"
if ($Apply) {
    $action = New-C360TaskAction -Execute $pwsh -Argument $testArg
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskName $testTask -Action $action -Trigger $trigger -Settings $settings -Description 'c360: answers dashboard test requests (certutil, trust stores; read-only)' -Force | Out-Null
}

if (-not $Apply) { Write-Host "`nDry run only. Re-run with -Apply." -ForegroundColor Yellow }
else { Write-Host "`nDone. Next: cd $Repo; docker compose up -d --build" -ForegroundColor Green }
