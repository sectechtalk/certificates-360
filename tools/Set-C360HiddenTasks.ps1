#requires -Version 7.0
<#
.SYNOPSIS
  Stops the console window that flashes on the desktop when a c360 scheduled task runs. Checks only by default;
  -Apply switches every c360 task on THIS computer to start PowerShell through conhost.exe --headless (never a window),
  and runs "c360 host tests" every 2 minutes instead of every minute.
.DESCRIPTION
  Tasks that run as the signed-in user start pwsh.exe in the desktop session. Windows opens a console window for it
  before PowerShell can read -WindowStyle Hidden, so a black window blinks on every run ("c360 host tests" did that
  every minute). conhost.exe --headless gives PowerShell its console without showing one. Nothing else changes: the
  same script, arguments, user, triggers and settings. Tasks that run as SYSTEM never show a window and are left alone.
  Run it in PowerShell 7 as administrator (the AD CS audit task runs elevated, so changing it needs elevation).
  It also prints each c360 task's last result, and for the two Let's Encrypt renewal tasks the end of their logs, so a
  failed renewal shows its reason here. For those renewals it also installs Posh-ACME and SecretManagement/SecretStore
  for all users (outside OneDrive, no reboot needed) and makes the vault open with no one at the keyboard; if the vault
  password is not known, -RefillVaultFrom resets the vault and refills it from a bundle made on the old host.
  Re-registering a task later (Initialize-C360Host.ps1 -Apply,
  Invoke-C360LanTls.ps1 -Apply, ...) keeps it hidden: those scripts use the same launcher (tools/C360.TaskAction.ps1).
.EXAMPLE
  pwsh -NoProfile -File .\tools\Set-C360HiddenTasks.ps1            # checks only
  pwsh -NoProfile -File .\tools\Set-C360HiddenTasks.ps1 -Apply     # switch, then checks
  pwsh -NoProfile -File .\tools\Set-C360HiddenTasks.ps1 -Apply -RefillVaultFrom 'D:\move\c360-vault.c360bundle'
#>
[CmdletBinding()]
param([switch]$Apply, [string]$Repo = (Split-Path -Parent $PSScriptRoot), [int]$HostTestsMinutes = 2,
      [string]$RefillVaultFrom)   # bundle from tools\Export-C360Move.ps1: reset the vault (no password) and refill it
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'C360.TaskAction.ps1')
. (Join-Path $PSScriptRoot 'C360.LocalModules.ps1')   # modules on this computer before OneDrive copies
$script:fails = 0
function Pass($m) { Write-Host "PASS  $m" -ForegroundColor Green }
function Fail($m, $fix) { $script:fails++; Write-Host "FAIL  $m" -ForegroundColor Red; if ($fix) { Write-Host "      Fix: $fix" -ForegroundColor Red } }
function Did($m) { Write-Host "DONE  $m" -ForegroundColor Green }
function Plan($m) { Write-Host "WOULD $m" -ForegroundColor Cyan }
function Info($m) { Write-Host "      $m" }

if (-not $IsWindows) { throw 'Run this on the Windows computer that runs the c360 tasks.' }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "== c360 scheduled tasks on $env:COMPUTERNAME ($(if ($Apply) { 'APPLY' } else { 'CHECK' }))" -ForegroundColor Cyan
if (-not (Test-Path $script:C360Conhost)) { throw "$($script:C360Conhost) is missing." }
if ($Apply -and -not $isAdmin) { throw 'Run -Apply from PowerShell 7 opened as administrator: Windows refuses to change the c360 tasks otherwise (Access is denied).' }

$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like 'c360*' | Sort-Object TaskName)
if (-not $tasks.Count) { Write-Host 'No c360 scheduled tasks on this computer. Nothing to do.' -ForegroundColor Yellow; exit 0 }

foreach ($t in $tasks) {
    $name = $t.TaskName
    $system = "$($t.Principal.UserId)" -match '^(S-1-5-18|SYSTEM|NT AUTHORITY\\SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$' -or $t.Principal.LogonType -eq 'ServiceAccount'
    $ps = @($t.Actions | Where-Object { "$($_.Execute)" -match '(pwsh|powershell)(\.exe)?"?$' })
    $hidden = @($t.Actions | Where-Object { Test-C360HiddenAction $_ })
    $changed = $false
    if ($system) { Pass "$name runs as $($t.Principal.UserId): no desktop window" }
    elseif (-not $ps.Count -and $hidden.Count) { Pass "$name starts hidden (conhost --headless)" }
    elseif (-not $ps.Count) { Info "$name runs $(@($t.Actions.Execute) -join ', '): not PowerShell, left alone" }
    elseif ($Apply) {
        $new = foreach ($a in $t.Actions) {
            if ("$($a.Execute)" -match '(pwsh|powershell)(\.exe)?"?$') {
                $p = @{ Execute = $a.Execute.Trim('"'); Argument = "$($a.Arguments)" }
                if ($a.WorkingDirectory) { $p.WorkingDirectory = $a.WorkingDirectory }
                New-C360TaskAction @p
            } else { $a }
        }
        $t.Actions = @($new); $changed = $true
    } else { Fail "$name starts $($ps[0].Execute) in the desktop session: a console window flashes each run" 'run this script with -Apply' }

    if ($name -eq 'c360 host tests') {
        $want = "PT$($HostTestsMinutes)M"
        $rep = @($t.Triggers | Where-Object { $_.Repetition -and $_.Repetition.Interval })
        $now = ($rep | Select-Object -First 1).Repetition.Interval
        if ($now -eq $want) { Pass "$name repeats every $HostTestsMinutes minutes" }
        elseif ($Apply) { foreach ($tr in $rep) { $tr.Repetition.Interval = $want }; $changed = $true }
        else { Fail "$name repeats $now (every minute starts PowerShell 1,440 times a day)" "run this script with -Apply (every $HostTestsMinutes minutes)" }
    }

    if ($changed) {
        try {
            Set-ScheduledTask -InputObject $t | Out-Null
            Did "$name now starts with no window$(if ($name -eq 'c360 host tests') { " and repeats every $HostTestsMinutes minutes" })"
        } catch { Fail "$name could not be changed: $($_.Exception.Message)" 'run PowerShell 7 as administrator and run this script again' }
    }
}

# ---------------- what the tasks need when nobody is watching ----------------
# The renewal tasks run at 3 AM with -NonInteractive. Two things stop them before they write a reason to their log:
#  1. Their modules sit in a OneDrive "Documents" folder as online-only files: when OneDrive is not running, loading
#     them fails with "The cloud file provider is not running". Fix: install them for all users outside OneDrive.
#  2. The SecretStore vault wants its password: with no one to type it, every secret read fails. Fix: no vault password
#     (the store stays encrypted to this Windows user, as on the earlier c360 host).
Write-Host "`n== unattended runs (3 AM renewals, hourly collector)" -ForegroundColor Cyan
$dotenv = @{}
$envFile = Join-Path $Repo '.env'
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$vault = $dotenv.C360_SECRET_VAULT ? $dotenv.C360_SECRET_VAULT : 'c360'
# Modules the tasks need, installed for all users (C:\Program Files\PowerShell\Modules), never only in OneDrive:
# tools/C360.LocalModules.ps1 puts OneDrive module folders last, so the tasks load these copies even when OneDrive
# (Files On-Demand) is not running.
$need = [ordered]@{ 'Posh-ACME' = '4.34.0'; 'Microsoft.PowerShell.SecretManagement' = '1.1.2'; 'Microsoft.PowerShell.SecretStore' = '1.0.6' }
foreach ($mod in $need.Keys) {
    $local = @(Get-Module -ListAvailable $mod -ErrorAction SilentlyContinue | Where-Object { $_.ModuleBase -notmatch '\\OneDrive[^\\]*\\' -and $_.Version -ge [version]$need[$mod] })
    if ($local.Count) { Pass "$mod $($local[0].Version) is on this computer ($(Split-Path (Split-Path $local[0].ModuleBase)))"; continue }
    if (-not $Apply) { Fail "$mod is only in OneDrive (or missing): the 3 AM renewals cannot load it while OneDrive is not running" 'run this script with -Apply (installs it for all users)'; continue }
    try {
        Install-Module $mod -Scope AllUsers -Repository PSGallery -MinimumVersion $need[$mod] -Force -AllowClobber -ErrorAction Stop
        Did "$mod installed for all users ($env:ProgramFiles\PowerShell\Modules)"
    } catch { Fail "could not install $($mod): $($_.Exception.Message)" "run: Install-Module $mod -Scope AllUsers -Force" }
}

$child = (Get-Process -Id $PID).Path
function Test-VaultOpens { & $child -NoProfile -NonInteractive -Command ". '$PSScriptRoot\C360.LocalModules.ps1'; Get-SecretInfo -Vault '$vault' -ErrorAction Stop | Out-Null" *> $null; $LASTEXITCODE -eq 0 }
$v = Get-SecretVault -Name $vault -ErrorAction SilentlyContinue
if (-not $v) { Fail "no vault '$vault' (C360_SECRET_VAULT in .env)" 'run tools\Import-C360Move.ps1 on this computer' }
else {
    # The vault remembers the folder its module was loaded from when it was registered: point it at the local copy.
    if ($v.ModulePath -match '\\OneDrive[^\\]*\\') {
        if ($Apply) {
            $wasDefault = $v.IsDefault
            Unregister-SecretVault -Name $vault
            Register-SecretVault -Name $vault -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault:$wasDefault
            Did "vault '$vault' now loads SecretStore from $((Get-SecretVault -Name $vault).ModulePath) (its secrets are unchanged)"
        } else { Fail "vault '$vault' loads SecretStore from OneDrive ($($v.ModulePath))" 'run this script with -Apply' }
    } else { Pass "vault '$vault' loads SecretStore from $($v.ModulePath)" }

    if ($RefillVaultFrom) {
        # The vault password is not known: keep a copy of the old store, start an empty one with no password, and
        # refill it with the secrets c360 uses from a bundle made by tools\Export-C360Move.ps1 on the old host.
        if (-not $Apply) { throw '-RefillVaultFrom needs -Apply.' }
        if (-not (Test-Path $RefillVaultFrom)) { throw "bundle not found: $RefillVaultFrom" }
        $store = Join-Path $env:LOCALAPPDATA 'Microsoft\PowerShell\secretmanagement\localstore'
        if (Test-Path $store) { $bak = "$store.backup-$(Get-Date -Format yyyyMMdd-HHmmss)"; Copy-Item $store $bak -Recurse; Did "kept a copy of the old store in $bak (opens again with its old password)" }
        Reset-SecretStore -Scope CurrentUser -Authentication None -Interaction None -Force
        Did 'SecretStore reset: empty, no password (encrypted to this Windows user)'
        & $child -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Import-C360Move.ps1') -Path $RefillVaultFrom -Repo $Repo -SecretsOnly
        if ($LASTEXITCODE -eq 0) { Did "vault '$vault' refilled from $RefillVaultFrom" } else { Fail "refill from $RefillVaultFrom failed (see above)" 'run this line again; the bundle passphrase is the one chosen on the old host' }
    }

    if (Test-VaultOpens) { Pass "vault '$vault' opens with no one at the keyboard" }
    elseif ($Apply -and -not $RefillVaultFrom) {
        Write-Host "      vault '$vault' asks for a password, so tasks cannot read it. Type the vault password once at the prompt (it is not shown or saved):" -ForegroundColor Yellow
        try {
            Set-SecretStoreConfiguration -Scope CurrentUser -Authentication None -Interaction None -Confirm:$false
            if (Test-VaultOpens) { Did "vault '$vault' opens with no one at the keyboard (no vault password; still encrypted to $env:USERNAME on this computer)" }
            else { Fail "vault '$vault' still does not open without a prompt" 'run: Set-SecretStoreConfiguration -Authentication None -Interaction None' }
        } catch { Fail "could not change vault '$vault': $($_.Exception.Message)" 'password not known? Make a bundle on the old host with tools\Export-C360Move.ps1, then run this script with -Apply -RefillVaultFrom <bundle>' }
    } else { Fail "vault '$vault' asks for a password: tasks running at night cannot read any secret" 'run this script with -Apply (asks for the vault password once), or -Apply -RefillVaultFrom <bundle> when the password is not known' }
}

# ---------------- last results, and why a Let's Encrypt renewal failed ----------------
Write-Host "`n== last run of each c360 task" -ForegroundColor Cyan
$logs = @{ 'c360 LAN TLS renewal' = 'local\lan-tls.log'; 'c360 public TLS renewal' = 'local\public-tls.log' }
foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object TaskName -like 'c360*' | Sort-Object TaskName) {
    $i = $t | Get-ScheduledTaskInfo
    $never = -not $i.LastRunTime -or $i.LastRunTime.Year -lt 2000
    $res = '0x{0:X}' -f $i.LastTaskResult
    # 0x41301 = running now, 0x41303 = has not run yet, 0x41325 = queued: none of them is a failure.
    $ok = $never -or $i.LastTaskResult -in 0, 0x41301, 0x41303, 0x41325
    $line = "$($t.TaskName): last run $(if ($never) { 'never' } else { $i.LastRunTime }), result $res, next $($i.NextRunTime), $($t.State)"
    if ($ok) { Pass $line } else { Fail $line $(if ($i.LastTaskResult -eq 0x80070002 -or $i.LastTaskResult -eq 0x8007010B) { "the program or folder in the task is missing (moved or updated PowerShell?): re-register the task" } else { $null }) }
    if (-not $ok -and $logs[$t.TaskName]) {
        $log = Join-Path $Repo $logs[$t.TaskName]
        if (Test-Path $log) { Info "end of $($log):"; Get-Content $log -Tail 15 | ForEach-Object { Info "  $_" } }
        else { Info "no log at ${log}: the script stopped before it wrote one (pwsh path, module or vault). Run it by hand to see the error." }
    }
}

Write-Host ''
if ($script:fails) { Write-Host "$($script:fails) FAIL line(s).$(if (-not $Apply) { ' Nothing was changed.' })" -ForegroundColor Red; exit 1 }
Write-Host 'RESULT: all PASS' -ForegroundColor Green
