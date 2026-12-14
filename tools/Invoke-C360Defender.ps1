#requires -Version 7.0
<#
.SYNOPSIS
  Runs the c360 renewal script on a target computer through Microsoft Defender for Endpoint Live Response, so nobody has
  to sit at that computer. Run it yourself on the c360 Docker host, in PowerShell 7, as the person who owns the vault.
.DESCRIPTION
  Live Response runs a script from the tenant's Live Response library as SYSTEM on an onboarded device. This script
  calls the Defender API (api.security.microsoft.com) with the app registration made by
  tools/Register-C360DefenderApp.ps1 (application permissions Machine.Read.All, Machine.LiveResponse, Library.Manage).
  The client secret is read from the SecretManagement vault (C360_SECRET_VAULT, secret c360-defender-secret) and is
  never printed. The c360 container never holds these rights: only this host-side script does.
  Modes:
  -Check [-Computer X]  PASS/FAIL: settings, secret, token, permissions, device found and active in Defender, c360.
                        With -Computer it also runs the renewal script's own read-only -Check on X through Live
                        Response, which proves Live Response, script signing and the agent end to end.
  -Publish              Uploads tools/Request-C360Renewal.ps1 to the Live Response library (overwrites).
                        -SigningThumbprint signs a copy first (needed when unsigned scripts are not allowed, for
                        example Defender for Business).
  -Install -Computer X  Live Response runs "-Install -Server <c360 URL>" on X: scheduled-task agent, then press Trust.
  -RunNow -Computer X   Live Response runs one agent pass ("-Run") on X now, instead of waiting for its task.
  -Dispatch             One pass over the c360 renewals: for each computer with a renewal waiting on it, installs the
                        agent (none yet) or runs it now (Trusted). Each renewal stage is pushed once per 30 minutes.
  -Schedule / -Unschedule  The scheduled task "c360 defender dispatcher" (every 5 minutes, as you, when signed in)
                        that runs -Dispatch. Without it, the computers' own agents still pick renewals up every 10 min.
  Limits (Microsoft): one Live Response session per device at a time, RunScript times out after 10 minutes, an offline
  device's request waits up to 2 hours, 10 calls per minute. Arguments may not contain ; & | ! or $.
  It never submits a CSR to a CA: issuing a certificate stays a person's step (Submit-C360Renewal.ps1).
.EXAMPLE
  pwsh -File .\tools\Invoke-C360Defender.ps1 -Check -Computer HOST01
  pwsh -File .\tools\Invoke-C360Defender.ps1 -Publish
  pwsh -File .\tools\Invoke-C360Defender.ps1 -Install -Computer HOST01
  pwsh -File .\tools\Invoke-C360Defender.ps1 -RunNow -Computer HOST01
#>
[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(ParameterSetName = 'Check')][switch]$Check,
    [Parameter(Mandatory, ParameterSetName = 'Publish')][switch]$Publish,
    [Parameter(Mandatory, ParameterSetName = 'Install')][switch]$Install,
    [Parameter(Mandatory, ParameterSetName = 'RunNow')][switch]$RunNow,
    [Parameter(Mandatory, ParameterSetName = 'Dispatch')][switch]$Dispatch,
    [Parameter(Mandatory, ParameterSetName = 'Schedule')][switch]$Schedule,
    [Parameter(Mandatory, ParameterSetName = 'Unschedule')][switch]$Unschedule,
    [Parameter(ParameterSetName = 'Check')][Parameter(Mandatory, ParameterSetName = 'Install')][Parameter(Mandatory, ParameterSetName = 'RunNow')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,62}$')][string]$Computer,
    [Parameter(ParameterSetName = 'Publish')][string]$SigningThumbprint,
    [Parameter(ParameterSetName = 'Publish')][string]$TimestampServer,
    [Parameter(ParameterSetName = 'Install')][switch]$TrustLabCA,
    [string]$Server,                                   # c360 URL as the target computer reaches it (default: c360 renewal.serverUrl)
    [string]$C360 = 'http://localhost:3360',           # c360 as this host reaches it
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$Vault,
    [string]$TenantId,
    [string]$ClientId,
    [int]$WaitMinutes = 12,
    [switch]$NoWait
)
$ErrorActionPreference = 'Stop'
$Api = 'https://api.security.microsoft.com/api'
$ScriptName = 'Request-C360Renewal.ps1'
$SecretName = 'c360-defender-secret'
$TaskName = 'c360 defender dispatcher'
$mode = $PSCmdlet.ParameterSetName
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
$script:fails = 0
function Line($ok, $name, $detail) { Say ("{0}  {1}: {2}" -f ($ok ? 'PASS' : 'FAIL'), $name, $detail) ($ok ? 'Green' : 'Red'); if (-not $ok) { $script:fails++ } }
function ErrText($e) { $d = $e.ErrorDetails.Message; if ($d) { try { $j = $d | ConvertFrom-Json; return ($j.error.message ?? $j.error ?? $d) } catch { return $d } }; $e.Exception.Message }

# ---- settings: .env next to compose.yaml ----
$dotenv = @{}
$envFile = Join-Path $Repo '.env'
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } }
}
$TenantId = $TenantId ? $TenantId : ($dotenv.C360_DEFENDER_TENANT_ID ? $dotenv.C360_DEFENDER_TENANT_ID : $dotenv.F360_TENANT_ID)
$ClientId = $ClientId ? $ClientId : $dotenv.C360_DEFENDER_CLIENT_ID
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ?? 'c360')

# c360 needs sign-in; the tools on this Docker host send the key c360 wrote to data\csr\host-tools.key instead.
$hostKeyFile = Join-Path $Repo 'data\csr\host-tools.key'
$C360Headers = @{ 'X-C360-Request' = '1' }
if (Test-Path $hostKeyFile) { $C360Headers['X-C360-Host-Key'] = (Get-Content -Raw $hostKeyFile).Trim() }
function Get-C360([string]$path) { Invoke-RestMethod "$C360$path" -Headers $C360Headers -TimeoutSec 20 }
function Get-ServerUrl {
    if ($Server) { return $Server.TrimEnd('/') }
    $u = try { (Get-C360 '/api/renewals').serverUrl } catch { $null }
    if (-not $u) { throw "No c360 URL for the target computer. Set renewal.serverUrl in config/c360.container.json, or pass -Server http://<c360 host IP>:3360" }
    $u.TrimEnd('/')
}
function Get-DefenderToken {
    if (-not $TenantId -or -not $ClientId) { throw "No Defender app settings. Run tools/Register-C360DefenderApp.ps1 -Apply first (it writes C360_DEFENDER_CLIENT_ID and C360_DEFENDER_TENANT_ID to $envFile)." }
    $secret = try { Get-Secret -Vault $Vault -Name $SecretName -AsPlainText -ErrorAction Stop } catch { $null }
    if (-not $secret) { throw "Secret '$SecretName' is not in vault '$Vault'. Run tools/Register-C360DefenderApp.ps1 -Apply." }
    $body = @{ client_id = $ClientId; client_secret = $secret; grant_type = 'client_credentials'; scope = 'https://api.securitycenter.microsoft.com/.default' }
    (Invoke-RestMethod -Method Post "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" -Body $body -ContentType 'application/x-www-form-urlencoded').access_token
}
function Get-TokenRoles($jwt) {
    $p = $jwt.Split('.')[1].Replace('-', '+').Replace('_', '/'); $p += '=' * ((4 - $p.Length % 4) % 4)
    @(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).roles)
}
function Invoke-Defender($method, $path, $body) {
    $p = @{ Method = $method; Uri = "$Api$path"; Headers = @{ Authorization = "Bearer $script:token" }; TimeoutSec = 60 }
    if ($body) { $p.Body = ($body | ConvertTo-Json -Depth 6); $p.ContentType = 'application/json' }
    Invoke-RestMethod @p
}
function Find-Machine([string]$name) {
    $n = $name.ToLower()
    $list = try { (Invoke-Defender GET "/machines?`$filter=$([uri]::EscapeDataString("startswith(computerDnsName,'$n')"))").value }
    catch { (Invoke-Defender GET "/machines?`$filter=$([uri]::EscapeDataString("computerDnsName eq '$n'"))").value }
    $all = @($list | Where-Object { $_.computerDnsName -and $_.computerDnsName.Split('.')[0] -eq $name })
    $all | Sort-Object lastSeen -Descending | Select-Object -First 1
}
function Test-Args([string]$a) { if ($a -match '[;&|!$]') { throw "Live Response arguments may not contain ; & | ! or `$ (got: $a)" } }

# Runs the renewal script from the library on one device; waits and prints its output unless -NoWait.
function Invoke-LiveResponse([string]$name, [string]$scriptArgs, [string]$comment) {
    Test-Args $scriptArgs
    $m = Find-Machine $name
    if (-not $m) { throw "Defender has no device named $name. Is it onboarded? Check: security.microsoft.com > Assets > Devices." }
    Say "Live Response on $($m.computerDnsName) (Defender id $($m.id), health $($m.healthStatus), last seen $($m.lastSeen)): $ScriptName $scriptArgs"
    $body = @{ Comment = $comment; Commands = @(@{ type = 'RunScript'; params = @(@{ key = 'ScriptName'; value = $ScriptName }, @{ key = 'Args'; value = $scriptArgs }) }) }
    try { $act = Invoke-Defender POST "/machines/$($m.id)/runliveresponse" $body }
    catch {
        $t = ErrText $_
        if ($t -match 'ActiveRequestAlreadyExists') { Say "        $name already has a Live Response session running. Try again in a few minutes." Yellow; return [pscustomobject]@{ status = 'Busy'; id = $null; output = $null } }
        throw "Defender refused Live Response on ${name}: $t. Check: Live Response is on (security.microsoft.com > Settings > Endpoints > Advanced features), the script is in the library (-Publish), and run -Check."
    }
    Say "        action $($act.id): $($act.status)"
    if ($NoWait) { return [pscustomobject]@{ status = $act.status; id = $act.id; output = $null } }
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    do {
        Start-Sleep 15
        $act = Invoke-Defender GET "/machineactions/$($act.id)"
        Say "        $($act.status) $(Get-Date -Format T)"
    } while ($act.status -in 'Pending', 'InProgress' -and (Get-Date) -lt $deadline)
    $out = $null
    if ($act.status -in 'Succeeded', 'Failed') {
        try {
            $link = (Invoke-Defender GET "/machineactions/$($act.id)/GetLiveResponseResultDownloadLink(index=0)").value
            $out = Invoke-RestMethod $link -TimeoutSec 60
            Say "        exit code $($out.exit_code)"
            if ($out.script_output) { $out.script_output -split "`n" | ForEach-Object { Say "        | $_" } }
            if ($out.script_errors) { $out.script_errors -split "`n" | ForEach-Object { Say "        ! $_" Red } }
        } catch { Say "        (no script output: $(ErrText $_))" Yellow }
        if ($act.commands.errors) { $act.commands.errors | ForEach-Object { Say "        ! $_" Red } }
    } elseif ($act.status -eq 'Pending') {
        Say "        still queued: Defender runs it when $name is online (requests wait up to 2 hours)." Yellow
    }
    [pscustomobject]@{ status = $act.status; id = $act.id; output = $out }
}
function Send-Dispatch($renewalId, $result, $detail) {
    try {
        $b = @{ via = 'defender'; status = $result.status; action = $result.id; detail = $detail } | ConvertTo-Json
        $null = Invoke-RestMethod -Method Post "$C360/api/renewals/$renewalId/dispatch" -Body $b -ContentType 'application/json' -Headers $C360Headers -TimeoutSec 20
    } catch { Say "        (could not note it on the c360 renewal: $(ErrText $_))" Yellow }
}
function Get-WaitingRenewal($name) { @((Get-C360 '/api/renewals').renewals | Where-Object { $_.target -eq $name -and $_.stage -in 'Waiting for CSR', 'Issued' -and $_.keyStore -eq 'machine' }) }

switch ($mode) {
    'Check' {
        Line ([bool]($TenantId -and $ClientId)) 'Settings' ($TenantId -and $ClientId ? "tenant $TenantId, app $ClientId (from $envFile)" : "C360_DEFENDER_CLIENT_ID / tenant missing in $envFile. Fix: Register-C360DefenderApp.ps1 -Apply")
        $hasSecret = [bool](Get-Command Get-SecretInfo -ErrorAction SilentlyContinue) -and [bool](Get-SecretInfo -Vault $Vault -Name $SecretName -ErrorAction SilentlyContinue)
        Line $hasSecret 'Secret' ($hasSecret ? "$SecretName in vault $Vault" : "$SecretName not in vault $Vault. Fix: Register-C360DefenderApp.ps1 -Apply")
        $script:token = $null
        if ($TenantId -and $ClientId -and $hasSecret) {
            try { $script:token = Get-DefenderToken; Line $true 'Token' 'signed in to the Defender API' } catch { Line $false 'Token' "$(ErrText $_). Fix: secret expired or wrong? Re-run Register-C360DefenderApp.ps1 -Apply -NewSecret" }
        }
        if ($script:token) {
            $roles = Get-TokenRoles $script:token
            $need = 'Machine.Read.All', 'Machine.LiveResponse', 'Library.Manage'
            $missing = @($need | Where-Object { $_ -notin $roles })
            Line (-not $missing) 'Permissions' ($missing ? "missing $($missing -join ', ') (admin consent). Fix: Register-C360DefenderApp.ps1 -Apply" : ($need -join ', '))
            try {
                $first = Invoke-Defender GET '/machines?$top=1'
                Line $true 'Defender API' "answers (tenant has Defender for Endpoint data; $(@($first.value).Count) device read)"
            } catch { Line $false 'Defender API' "$(ErrText $_). No Defender for Endpoint P2 / Defender for Business in this tenant, or the API is not provisioned yet." }
            if ($Computer) {
                $m = try { Find-Machine $Computer } catch { $null }
                Line ([bool]$m) "Device $Computer" ($m ? "$($m.computerDnsName): onboarding $($m.onboardingStatus), health $($m.healthStatus), last seen $($m.lastSeen), $($m.osPlatform)" : 'not found in Defender. Fix: onboard it (Invoke-FleetDefenderOnboarding.ps1) and wait for it to report')
            }
        }
        try { $u = Get-ServerUrl; Line $true 'c360' "$C360 answers; target computers use $u" } catch { Line $false 'c360' (ErrText $_) }
        if ($Computer -and $script:token -and -not $script:fails) {
            Say "Live test: $ScriptName -Check on $Computer through Live Response (read-only)..." Cyan
            $r = Invoke-LiveResponse $Computer '-Check' 'c360 check'
            $ran = $r.status -eq 'Succeeded' -or ($r.output -and $null -ne $r.output.exit_code)
            Line $ran 'Live Response' ($ran ? "ran on $Computer (agent checks above: exit code $($r.output.exit_code); 1 = agent not installed or not trusted yet)" : "status $($r.status). If the script is missing: -Publish. Unsigned-script error: -Publish -SigningThumbprint <code-signing cert>, or turn on 'Live Response unsigned script execution' (Defender for Endpoint P2 only).")
        } elseif (-not $Computer) { Say 'Add -Computer <name> to also test Live Response on that computer.' }
        if ($script:fails) { Say "$($script:fails) check(s) failed." Red; exit 1 }
        Say 'All Defender checks passed.' Green
    }
    'Publish' {
        $src = Join-Path $Repo "tools\$ScriptName"
        if (-not (Test-Path $src)) { throw "No $src" }
        $file = $src
        if ($SigningThumbprint) {
            $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $SigningThumbprint -and $_.HasPrivateKey } | Select-Object -First 1
            if (-not $cert) { throw "No code-signing certificate $SigningThumbprint with a private key in CurrentUser\My or LocalMachine\My." }
            $tmp = Join-Path ([IO.Path]::GetTempPath()) "c360-lr-$([guid]::NewGuid().ToString('n').Substring(0, 8))"
            New-Item -ItemType Directory $tmp | Out-Null
            $file = Join-Path $tmp $ScriptName
            Copy-Item $src $file
            $sig = @{ FilePath = $file; Certificate = $cert; HashAlgorithm = 'SHA256' }
            if ($TimestampServer) { $sig.TimestampServer = $TimestampServer }
            $s = Set-AuthenticodeSignature @sig
            if ($s.Status -ne 'Valid') { throw "Signing failed: $($s.Status) $($s.StatusMessage)" }
            Say "Signed with $($cert.Subject) ($SigningThumbprint)."
        }
        $script:token = Get-DefenderToken
        $form = @{ file = Get-Item $file; Description = 'c360 renewal script and agent (Certificates 360)'; HasParameters = 'true'
            ParametersDescription = '-Install -Server http://c360-host:3360 (agent), -Run (one pass now), -Check (read-only)'; OverrideIfExists = 'true' }
        $null = Invoke-RestMethod -Method Post "$Api/libraryfiles" -Headers @{ Authorization = "Bearer $script:token" } -Form $form -TimeoutSec 120
        $hash = (Get-FileHash $file -Algorithm SHA256).Hash
        Say "Uploaded $ScriptName to the Live Response library (SHA-256 $hash)." Green
        Say 'Check: security.microsoft.com > Settings > Endpoints > Library management lists it with today''s date.'
        if ($tmp) { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    }
    'Install' {
        $script:token = Get-DefenderToken
        $a = "-Install -Server $(Get-ServerUrl)$($TrustLabCA ? ' -TrustLabCA' : '')"
        $r = Invoke-LiveResponse $Computer $a 'c360 renewal agent install'
        foreach ($w in Get-WaitingRenewal $Computer) { Send-Dispatch $w.id $r 'agent install' }
        Say "Next: press Trust for $($Computer.ToUpper()) under Renewal agents on the c360 Renewals page. Check: pwsh -File `"$PSCommandPath`" -Check -Computer $Computer" Yellow
    }
    'RunNow' {
        $script:token = Get-DefenderToken
        $r = Invoke-LiveResponse $Computer '-Run' 'c360 renewal agent run'
        foreach ($w in Get-WaitingRenewal $Computer) { Send-Dispatch $w.id $r 'agent run' }
        Say "Check: the c360 Renewals page shows the renewal's next stage." Yellow
    }
    'Dispatch' {
        $stateFile = Join-Path $Repo 'data\defender\dispatch.json'
        New-Item -ItemType Directory -Force (Split-Path $stateFile) | Out-Null
        $state = @{}
        if (Test-Path $stateFile) { (Get-Content -Raw $stateFile | ConvertFrom-Json -AsHashtable).GetEnumerator() | ForEach-Object { $state[$_.Key] = $_.Value } }
        $renewals = @((Get-C360 '/api/renewals').renewals | Where-Object { $_.stage -in 'Waiting for CSR', 'Issued' -and $_.keyStore -eq 'machine' })
        $agents = @((Get-C360 '/api/agents').agents)
        $due = @($renewals | Where-Object { -not $state["$($_.id)|$($_.stage)"] -or ([datetime]$state["$($_.id)|$($_.stage)"]) -lt (Get-Date).AddMinutes(-30) })
        if (-not $due) { Say "$(Get-Date -Format s) nothing to push."; return }
        $script:token = Get-DefenderToken
        foreach ($g in $due | Group-Object target) {
            $agent = $agents | Where-Object computer -eq $g.Name.ToUpper()
            if ($agent -and $agent.status -ne 'Trusted') { Say "$($g.Name): agent is $($agent.status); press Trust on the Renewals page. Skipped."; continue }
            $a = $agent ? '-Run' : "-Install -Server $(Get-ServerUrl)"
            try { $r = Invoke-LiveResponse $g.Name $a "c360 dispatch: $(($g.Group.id) -join ', ')" }
            catch { Say "$($g.Name): $($_.Exception.Message)" Red; $r = [pscustomobject]@{ status = 'Failed'; id = $null; output = $null } }
            foreach ($w in $g.Group) { Send-Dispatch $w.id $r ($agent ? 'agent run' : 'agent install'); $state["$($w.id)|$($w.stage)"] = (Get-Date).ToString('o') }
        }
        $state | ConvertTo-Json | Set-Content $stateFile
    }
    'Schedule' {
        $pwsh = (Get-Command pwsh).Source
        $arg = "-NoProfile -NonInteractive -File `"$PSCommandPath`" -Dispatch -NoWait"
        . (Join-Path $PSScriptRoot 'C360.TaskAction.ps1')   # conhost --headless: no console window on the desktop
        $action = New-C360TaskAction -Execute $pwsh -Argument $arg -WorkingDirectory $Repo
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
        $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 20)
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'c360: pushes waiting renewals to their computers through Defender Live Response.' -Force | Out-Null
        Say "Scheduled '$TaskName': every 5 minutes, as $env:USERNAME, when signed in: $pwsh $arg" Green
        Say "Check: Get-ScheduledTask -TaskName '$TaskName' | Get-ScheduledTaskInfo | Format-List LastRunTime,LastTaskResult,NextRunTime"
    }
    'Unschedule' {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Say "Removed '$TaskName'. Check: Get-ScheduledTask -TaskName '$TaskName' -ErrorAction SilentlyContinue (no output = removed)" Green
    }
}
