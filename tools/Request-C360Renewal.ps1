<#
.SYNOPSIS
  c360 closed-loop renewal, run ON THE TARGET COMPUTER (for example HOST01). Makes a new private key in this computer's
  TPM, sends the CSR to c360, waits for the issued certificate, installs it and reports back. The same script is also
  the renewal agent: -Install puts it on a scheduled task so c360 renewals need nobody at this computer.
.DESCRIPTION
  Modes (one per run):
  - Manual (-Server -Id -Token): one renewal, with the one-time token from the c360 Renewals page. Waits for the
    certificate (-WaitMinutes). The token is never printed.
  - -Install -Server: installs the renewal agent. Copies this script to C:\ProgramData\c360\agent (SYSTEM and
    Administrators only), makes a random agent key there, registers it with c360 (status Pending until someone presses
    Trust on the c360 Renewals page) and creates the scheduled task "c360 renewal agent" (SYSTEM, every
    -IntervalMinutes and at startup). Run elevated, by hand or through Defender Live Response (tools/Invoke-C360Defender.ps1).
    Re-running -Install keeps the same key, so a trusted agent stays trusted.
  - -Run: one agent pass (what the scheduled task and Defender "run now" do). Asks c360 for this computer's renewals and
    moves each one as far as it can without waiting: makes the key and sends the CSR, or installs an issued
    certificate and reports it. Silent; log in C:\ProgramData\c360\agent\logs (14 days kept).
  - -Check: PASS/FAIL lines for the agent (config, task, last run, c360 reachable, Trusted, TPM). Exit 1 on any FAIL.
  - -Remove: deletes the scheduled task and the agent folder (the key). Press Remove on the c360 Renewals page too.
  Per renewal: certreq -new with the Microsoft Platform Crypto Provider (the key is created inside this computer's TPM
  and is not exportable), then certreq -accept installs the issued certificate next to its key. Nothing else changes:
  no other certificate is touched, removed or exported. User-store renewals need the manual mode (the agent runs as
  SYSTEM, which has no user store of the person). Works in Windows PowerShell 5.1 and PowerShell 7.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Request-C360Renewal.ps1 -Server http://c360.example.test:3360 -Id 0123456789abcdef -Token <from the Renewals page>
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Request-C360Renewal.ps1 -Install -Server http://c360.example.test:3360
  powershell -ExecutionPolicy Bypass -File C:\ProgramData\c360\agent\Request-C360Renewal.ps1 -Check
#>
[CmdletBinding(DefaultParameterSetName = 'Manual')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Manual')][Parameter(ParameterSetName = 'Install')][string]$Server,
    [Parameter(Mandatory, ParameterSetName = 'Manual')][ValidatePattern('^[0-9a-f]{16}$')][string]$Id,
    [Parameter(Mandatory, ParameterSetName = 'Manual')][ValidatePattern('^[0-9a-f]{64}$')][string]$Token,
    [Parameter(ParameterSetName = 'Manual')][int]$WaitMinutes = 120,
    # add the issuing CA chain c360 holds to this computer's Trusted Root / Intermediate stores (agent: remembered by -Install)
    [Parameter(ParameterSetName = 'Manual')][Parameter(ParameterSetName = 'Install')][switch]$TrustLabCA,
    [Parameter(Mandatory, ParameterSetName = 'Install')][switch]$Install,
    [Parameter(ParameterSetName = 'Install')][ValidateRange(5, 1440)][int]$IntervalMinutes = 10,
    [Parameter(Mandatory, ParameterSetName = 'Run')][switch]$Run,
    [Parameter(Mandatory, ParameterSetName = 'Check')][switch]$Check,
    [Parameter(Mandatory, ParameterSetName = 'Remove')][switch]$Remove,
    [string]$WorkDir = (Join-Path $env:ProgramData 'c360\renewals')
)
$ErrorActionPreference = 'Stop'
$AgentVersion = '2026.11.16'
$AgentDir = Join-Path $env:ProgramData 'c360\agent'
$AgentConfig = Join-Path $AgentDir 'agent.json'
$AgentScript = Join-Path $AgentDir 'Request-C360Renewal.ps1'
$TaskName = 'c360 renewal agent'
$mode = $PSCmdlet.ParameterSetName
# Unattended modes write plain output (scheduled task log, Defender Live Response result); manual mode keeps colours.
$script:Plain = $mode -ne 'Manual'
function Say($m, $c = 'Gray') { if ($script:Plain) { Write-Output $m } else { Write-Host $m -ForegroundColor $c } }
function Step($n, $m) { Say "[$n/5] $m" Cyan }
function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Assert-Server($s) {
    $s = "$s".TrimEnd('/')
    if ($s -notmatch '^https?://[A-Za-z0-9.-]+(:\d+)?$') { throw "-Server must look like http://c360-host:3360 (got '$s')" }
    $s
}
function Api($method, $path, $body) {
    $p = @{ Method = $method; Uri = "$script:Server$path"; Headers = $script:Headers; TimeoutSec = 30; UseBasicParsing = $true }
    if ($body) { $p.Body = ($body | ConvertTo-Json -Compress); $p.ContentType = 'application/json' }
    Invoke-WebRequest @p
}
function Read-AgentConfig {
    if (-not (Test-Path $AgentConfig)) { return $null }
    Get-Content -Raw $AgentConfig | ConvertFrom-Json
}
function Use-Agent($cfg) {
    $script:Server = Assert-Server $cfg.server
    $script:Headers = @{ 'X-C360-Agent' = $cfg.computer; 'X-C360-Agent-Key' = $cfg.key }
}

# ---- One renewal: key + CSR, send, (wait), install, report. -WaitMinutes 0 = do what is possible now and return. ----
function Invoke-C360Renewal([string]$RenewalId, [int]$Wait, [bool]$Trust) {
    $base = "/api/renewals/$RenewalId"
    Step 1 "Ask c360 what to request (renewal $RenewalId)"
    $req = (Api GET "$base/request").Content | ConvertFrom-Json
    if ($req.target -and $req.target -ne $env:COMPUTERNAME) {
        throw "This renewal is for computer '$($req.target)', but this is $env:COMPUTERNAME. Nothing was changed. Run it on $($req.target), or cancel it on the Renewals page and press Renew again with $env:COMPUTERNAME as the computer."
    }
    $machine = $req.keyStore -eq 'machine'
    if ($machine -and -not (Test-Admin)) { throw 'This renewal goes to the machine store: run it in an elevated (Run as administrator) PowerShell window.' }
    Say "        $($req.commonName)  DNS: $($req.dnsNames -join ', ')  key: $($req.keyAlgorithm) in the TPM  store: $(if ($machine) { 'LocalMachine\My' } else { 'CurrentUser\My' })"

    New-Item -ItemType Directory -Force $WorkDir | Out-Null
    $inf = Join-Path $WorkDir "$RenewalId.inf"; $csr = Join-Path $WorkDir "$RenewalId.csr"; $cer = Join-Path $WorkDir "$RenewalId.cer"
    $storeFlag = if ($machine) { '-machine' } else { '-user' }

    if (-not (Test-Path $csr)) {
        Step 2 'Make the key in the TPM and build the CSR'
        $tpm = Get-Tpm -ErrorAction SilentlyContinue
        if ($tpm -and -not $tpm.TpmReady) { throw 'The TPM is present but not ready (Get-Tpm). Fix that first.' }
        $san = if ($req.dnsNames) { ($req.dnsNames | ForEach-Object { "_continue_ = `"dns=$_&`"" }) -join "`r`n" } else { '' }
        $keyLines = if ($req.keyAlgorithm -like 'EC*') { "KeyAlgorithm = ECDSA_P256`r`nKeyLength = 256`r`nKeyUsage = 0x80" } else { "KeyAlgorithm = RSA`r`nKeyLength = 2048`r`nKeyUsage = 0xa0" }
        $cn = $req.commonName -replace '"', ''
        @"
[Version]
Signature = "`$Windows NT`$"

[NewRequest]
Subject = "CN=$cn"
$keyLines
ProviderName = "Microsoft Platform Crypto Provider"
MachineKeySet = $(if ($machine) { 'TRUE' } else { 'FALSE' })
Exportable = FALSE
RequestType = PKCS10
HashAlgorithm = SHA256
FriendlyName = "c360 renewal $RenewalId"

[EnhancedKeyUsageExtension]
OID = 1.3.6.1.5.5.7.3.1
OID = 1.3.6.1.5.5.7.3.2
$(if ($san) { "`r`n[Extensions]`r`n2.5.29.17 = `"{text}`"`r`n$san" })
"@ | Set-Content -LiteralPath $inf -Encoding ASCII
        & certreq.exe -new -q $storeFlag $inf $csr 2>&1 | ForEach-Object { Say "        $_" }
        if ($LASTEXITCODE -or -not (Test-Path $csr)) { throw "certreq -new failed (exit $LASTEXITCODE). Is the TPM available? Check: Get-Tpm" }
    } else {
        Say "[2/5] CSR already made ($csr)."
    }
    # Send it unless c360 already has it (a re-run after a lost answer). c360 accepts exactly one CSR per renewal.
    $state = (Api GET "$base/certificate").StatusCode
    if ($state -eq 202) {
        try {
            Step 3 'Send the CSR to c360'
            $null = Api POST "$base/csr" @{ csr = [IO.File]::ReadAllText($csr) }   # not Get-Content: PS 5.1 would send it as an object
            Say '        sent. Next: submit it to the CA (c360 Renewals page, "Submit" command, on the Docker host).'
        } catch {
            if ("$_ $($_.Exception.Message)" -notmatch 'already has its CSR|409') { throw }
            Say '[3/5] c360 already has this CSR.'
        }
    }

    Step 4 $(if ($Wait -gt 0) { "Wait for the issued certificate (up to $Wait minutes)" } else { 'Is the certificate issued yet?' })
    $deadline = (Get-Date).AddMinutes($Wait)
    do {
        $r = Api GET "$base/certificate"
        if ($r.StatusCode -eq 200) {
            # Windows PowerShell 5.1 returns a non-text content type (application/x-pem-file) as a byte array.
            $text = if ($r.Content -is [byte[]]) { [Text.Encoding]::ASCII.GetString($r.Content) } else { [string]$r.Content }
            if ($text -notmatch '-----BEGIN CERTIFICATE-----') { throw "c360 did not return a PEM certificate." }
            [IO.File]::WriteAllText($cer, $text); break
        }
        if ($Wait -le 0) { break }
        Say "        not issued yet ($([int]($deadline - (Get-Date)).TotalMinutes) min left)"
        Start-Sleep 30
    } while ((Get-Date) -lt $deadline)
    if (-not (Test-Path $cer)) {
        if ($Wait -le 0) { Say '        not issued yet; the next run picks it up.'; return }
        throw "No certificate yet. Run this same command again after the CA has issued it."
    }
    # certreq -accept needs the issuing chain to build on this computer. Lab CAs are not trusted outside the lab domain.
    $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $cer
    $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = 'NoCheck'
    if (-not $ch.Build($x)) {
        $why = ($ch.ChainStatus | ForEach-Object Status) -join ', '
        $chain = ((Api GET "$base/chain").Content | ConvertFrom-Json).chain
        if (-not $chain) { throw "The certificate's chain does not build on this computer ($why), and c360 holds no CA certificate for it." }
        $missing = @($chain | Where-Object { -not (Test-Path (Join-Path $(if ($_.root) { 'Cert:\LocalMachine\Root' } else { 'Cert:\LocalMachine\CA' }) $_.thumbprint)) })
        $missing | ForEach-Object { Say ("        not trusted here: {0}  ({1}, thumbprint {2})" -f $_.subject, $(if ($_.root) { 'root' } else { 'intermediate' }), $_.thumbprint) Yellow }
        if (-not $Trust) {
            if ($script:Plain) { throw "This computer does not trust the issuing CA ($why). Deploy the CA certificate(s) above to it, or reinstall the agent with -Install -TrustLabCA." }
            throw "This computer does not trust the issuing CA ($why). To trust the CA(s) listed above and finish, run this same command again with -TrustLabCA."
        }
        foreach ($c in $missing) {
            $f = Join-Path $WorkDir "$RenewalId-ca-$($c.thumbprint).cer"
            [IO.File]::WriteAllText($f, $c.pem)
            $storeName = if ($c.root) { 'Cert:\LocalMachine\Root' } else { 'Cert:\LocalMachine\CA' }
            Import-Certificate -FilePath $f -CertStoreLocation $storeName | Out-Null
            Say "        added to $storeName : $($c.subject)" Green
        }
    }
    & certreq.exe -accept -q $storeFlag $cer 2>&1 | ForEach-Object { Say "        $_" }
    if ($LASTEXITCODE) { throw "certreq -accept failed (exit $LASTEXITCODE). If it says the chain is not trusted, this computer does not trust the issuing CA yet." }

    Step 5 'Check and report to c360'
    $store = if ($machine) { 'Cert:\LocalMachine\My' } else { 'Cert:\CurrentUser\My' }
    $installed = Get-Item -LiteralPath (Join-Path $store $x.Thumbprint)
    $provider = ((& certutil.exe $(if (-not $machine) { '-user' }) -store My $x.Thumbprint) -match 'Provider = ' | Select-Object -First 1) -replace '.*Provider = ', ''
    $null = Api POST "$base/installed" @{ thumbprint = $x.Thumbprint.ToLower(); computer = $env:COMPUTERNAME; store = $store; provider = "$provider".Trim(); hasPrivateKey = [bool]$installed.HasPrivateKey }
    Say ("Done. {0}  expires {1:yyyy-MM-dd}  thumbprint {2}  key: {3}  private key present: {4}" -f $x.Subject, $x.NotAfter, $x.Thumbprint, "$provider".Trim(), $installed.HasPrivateKey) Green
    Say "Check: Get-Item $store\$($x.Thumbprint) | Format-List Subject,NotAfter,HasPrivateKey; certutil $(if (-not $machine) { '-user ' })-store My $($x.Thumbprint) | findstr Provider"
}

# ---- Agent: check ----
# -PendingOk: right after -Install, Pending (waiting for Trust) is expected and not a failure.
function Invoke-AgentCheck([bool]$PendingOk = $false) {
    function Line($ok, $name, $detail) { Say ("{0}  {1}: {2}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name, $detail) $(if ($ok) { 'Green' } else { 'Red' }); if (-not $ok) { $script:checkFails++ } }
    $script:checkFails = 0
    $cfg = Read-AgentConfig
    Line ([bool]$cfg) 'Agent installed' $(if ($cfg) { "$AgentConfig (server $($cfg.server), version $($cfg.version))" } else { "no $AgentConfig. Fix: run this script with -Install -Server <c360 URL>, elevated." })
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        $info = $task | Get-ScheduledTaskInfo
        Line ($task.State -ne 'Disabled') 'Scheduled task' ("'$TaskName' $($task.State), next run $($info.NextRunTime)")
        $neverRan = $info.LastRunTime -lt [datetime]'2000-01-01'
        Line ($neverRan -or $info.LastTaskResult -in 0, 267009) 'Last run' $(if ($neverRan) { 'not run yet' } else { "$($info.LastRunTime) result $($info.LastTaskResult) (0 = OK). Log: $AgentDir\logs" })
    } else { Line $false 'Scheduled task' "'$TaskName' not found. Fix: run -Install again." }
    if ($cfg) {
        Use-Agent $cfg
        try {
            $st = (Api GET '/api/agent/status').Content | ConvertFrom-Json
            if ($PendingOk -and $st.status -eq 'Pending') { Say "WAIT  Trusted in c360: $($st.computer) is Pending. Press Trust for it on the c360 Renewals page." Yellow }
            else { Line ($st.status -eq 'Trusted') 'Trusted in c360' $(if ($st.status -eq 'Trusted') { "$($st.computer) is Trusted" } else { "$($st.computer) is $($st.status). Fix: press Trust for $($st.computer) on the c360 Renewals page." }) }
        } catch { Line $false 'c360 reachable' "$($script:Server): $($_.Exception.Message). Fix: is c360 up, and is this computer on its network?" }
    }
    $tpm = Get-Tpm -ErrorAction SilentlyContinue
    Line ([bool]($tpm -and $tpm.TpmReady)) 'TPM ready' $(if ($tpm) { "present $($tpm.TpmPresent), ready $($tpm.TpmReady)" } else { 'Get-Tpm returned nothing (run elevated)' })
    if ($script:checkFails) { Say "$($script:checkFails) check(s) failed." Red; exit 1 }
    Say 'All agent checks passed.' Green
}

switch ($mode) {
    'Manual' {
        $script:Server = Assert-Server $Server
        $script:Headers = @{ 'X-C360-Token' = $Token }
        Invoke-C360Renewal -RenewalId $Id -Wait $WaitMinutes -Trust ([bool]$TrustLabCA)
    }
    'Install' {
        if (-not (Test-Admin)) { throw 'Run -Install elevated (Run as administrator), or through Defender Live Response (runs as SYSTEM).' }
        $old = Read-AgentConfig
        if (-not $Server -and $old) { $Server = $old.server }
        if (-not $Server) { throw '-Server is required the first time, for example -Server http://c360-host:3360' }
        $Server = Assert-Server $Server
        Say "c360 renewal agent $AgentVersion on $env:COMPUTERNAME -> $Server"
        try { $null = Invoke-WebRequest -Uri "$Server/api/health" -UseBasicParsing -TimeoutSec 15 } catch { throw "c360 is not reachable at $Server from $env:COMPUTERNAME ($($_.Exception.Message)). Nothing was installed." }
        New-Item -ItemType Directory -Force $AgentDir, (Join-Path $AgentDir 'logs') | Out-Null
        # SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) only: the folder holds the agent key.
        & icacls.exe $AgentDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE) { throw "icacls could not lock down $AgentDir (exit $LASTEXITCODE)." }
        if ($PSCommandPath -and ((Resolve-Path $PSCommandPath).Path -ne $AgentScript)) { Copy-Item -LiteralPath $PSCommandPath $AgentScript -Force }
        # Keep the key on a reinstall to the same server, so a trusted agent stays trusted.
        $key = if ($old -and $old.server -eq $Server -and $old.key -match '^[0-9a-f]{64}$') { $old.key } else {
            $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); (($b | ForEach-Object { $_.ToString('x2') }) -join '')
        }
        $trust = [bool]$TrustLabCA -or [bool]($old -and $old.trustLabCA -and -not $PSBoundParameters.ContainsKey('TrustLabCA'))
        $cfg = [pscustomobject]@{ server = $Server; computer = $env:COMPUTERNAME.ToUpper(); key = $key; trustLabCA = $trust; version = $AgentVersion; installedAt = (Get-Date).ToString('o') }
        $cfg | ConvertTo-Json | Set-Content -LiteralPath $AgentConfig -Encoding ASCII
        Use-Agent $cfg
        $reg = (Api POST '/api/agents/register' @{ computer = $cfg.computer; version = $AgentVersion }).Content | ConvertFrom-Json
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$AgentScript`" -Run"
        $every = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
        $boot = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $every, $boot -Principal $principal -Settings $settings -Description "c360 renewal agent: asks $Server every $IntervalMinutes minutes for renewals for this computer (TPM key, CSR, install). Remove: $AgentScript -Remove" -Force | Out-Null
        Say "Installed: task '$TaskName' (SYSTEM, every $IntervalMinutes min and at startup), script $AgentScript, trust lab CA: $trust." Green
        if ($reg.status -ne 'Trusted') { Say "NEXT: press Trust for $($cfg.computer) under Renewal agents on the c360 Renewals page ($Server/#renewals). Until then the agent does nothing." Yellow }
        Invoke-AgentCheck -PendingOk $true
    }
    'Run' {
        $cfg = Read-AgentConfig
        if (-not $cfg) { Write-Output "No agent config ($AgentConfig). Run -Install first."; exit 2 }
        $logDir = Join-Path $AgentDir 'logs'
        New-Item -ItemType Directory -Force $logDir | Out-Null
        Get-ChildItem $logDir -Filter 'agent-*.log' | Where-Object LastWriteTime -lt (Get-Date).AddDays(-14) | Remove-Item -Force -ErrorAction SilentlyContinue
        $mutex = New-Object Threading.Mutex($false, 'Global\c360-renewal-agent')
        if (-not $mutex.WaitOne(0)) { Write-Output 'Another agent run is in progress (scheduled task or Defender). Nothing to do.'; exit 0 }
        $failed = 0
        try {
            Start-Transcript -Path (Join-Path $logDir ("agent-{0:yyyyMMdd}.log" -f (Get-Date))) -Append | Out-Null
            Use-Agent $cfg
            Say "c360 renewal agent $AgentVersion on $env:COMPUTERNAME, $(Get-Date -Format s), server $($cfg.server)"
            try { $work = (Api GET '/api/agent/renewals').Content | ConvertFrom-Json }
            catch { Say "c360 refused or did not answer: $($_.Exception.Message). If it says Pending, press Trust on the Renewals page; if 'wrong key', run -Install again."; $failed++; $work = $null }
            if ($work) {
                if (-not $work.renewals) { Say 'No renewals for this computer.' }
                foreach ($r in $work.renewals) {
                    if ($r.keyStore -ne 'machine') { Say "Skip $($r.id) ($($r.commonName)): user-store renewal, use the manual command in that person's session."; continue }
                    try { Invoke-C360Renewal -RenewalId $r.id -Wait 0 -Trust ([bool]$cfg.trustLabCA) }
                    catch { Say "FAILED $($r.id) ($($r.commonName)): $($_.Exception.Message)"; $failed++ }
                }
            }
        } finally {
            try { Stop-Transcript | Out-Null } catch { }
            $mutex.ReleaseMutex(); $mutex.Dispose()
        }
        if ($failed) { exit 1 }
    }
    'Check' { Invoke-AgentCheck }
    'Remove' {
        if (-not (Test-Admin)) { throw 'Run -Remove elevated.' }
        $cfg = Read-AgentConfig
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $AgentDir -Recurse -Force -ErrorAction SilentlyContinue
        Say "Removed task '$TaskName' and $AgentDir (renewal work files in $WorkDir and installed certificates are kept)." Green
        if ($cfg) { Say "Also press Remove for $($cfg.computer) under Renewal agents on the c360 Renewals page ($($cfg.server)/#renewals)." Yellow }
        Say "Check: Get-ScheduledTask -TaskName '$TaskName' -ErrorAction SilentlyContinue   (no output = removed)"
    }
}
