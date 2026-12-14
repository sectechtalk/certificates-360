#requires -Version 7.0
<#
.SYNOPSIS
  AD CS audit for c360: certificate templates and enrollment rights (ESC1-ESC16, KB5005413), the certificates each
  CA issued, and the CA hierarchy and health. Writes them to the c360 inbox. Read-only.
.DESCRIPTION
  WHICH CAs: the AD CS targets list, data\tests\adcs-targets.json (shared with the c360 container). Add, pause or
  remove a target on the c360 page "AD CS targets", or edit the file. Each target names:
    connect  network a CA reached over the network from this computer (the default for a new target): LDAP to its
                     domain, remote registry and the CertEnroll share over SMB, its database over the CA's RPC
                     interface, IIS by plain HTTP requests. No remoting, nothing runs on the CA. The reads run in a
                     process whose network logons use the target's login (like runas /netonly, without typing).
             hyperv  a CA running as a Hyper-V VM on this computer, reached by PowerShell Direct (the local Hyper-V
                     channel; no network remoting, no WinRM)
             local   this computer is the CA
    server   the CA's full DNS name (network); its domain is the rest of the name unless the target names "domain"
    vm       the VM name (hyperv)
    secret   the vault secret (vault C360_SECRET_VAULT) holding the login: a PSCredential (user and password). Only the
             secret named in C360_CA_ADMIN_SECRET may be a bare password, paired with C360_CA_ADMIN_USER.
    owner    who owns the findings for that CA (findings tracker)
  The first run makes the list from .env (C360_CA_VM with C360_CA_ADMIN_SECRET, plus C360_ADCS_TARGETS=VM=secret,...).
  Passwords are never shown, typed or written anywhere: they stay in the vault on this computer.

  WHAT it reads, inside each CA (it only READS):
    Active Directory (LDAP, configuration partition)
      - every certificate template: flags, EKUs, issuance policies, owner and permissions
      - every enrollment service (CA) and the templates it publishes, with its owner and permissions
      - owner and permissions of the PKI containers (Public Key Services, Certificate Templates, NTAuthCertificates ...)
      - issuance policies linked to a group (msDS-OIDToGroupLink)
      - the CA certificates the forest trusts (Certification Authorities, AIA, NTAuthCertificates, enrollment services)
    The CA's registry: EditFlags, InterfaceFlags, DisableExtensionList, CA permissions, CA type, key storage provider,
      CRL schedule, audit filter; NTLM settings; the Certification Services audit policy (auditpol /get)
    The CA database (read-only view): certificates issued that are still valid or expired in the last -IssuedDays
      days: requester, caller, template, subject, SAN, EKUs, SID extension, request attributes. No private keys.
    CRLs: the CA's own CRL files, and every CDP / AIA / OCSP address in its certificate and in its newest issued
      certificate, fetched from the CA (HTTP GET or LDAP read) to prove they answer and the CRLs are current
    IIS (appcmd list only): web enrollment and enrollment web service applications, bindings, SSL, EPA, providers
    Locksmith cross-check (third party, free): after the c360 reads, the same CA runs Locksmith
      (github.com/jakehildreth/Locksmith) in -Mode 2 only (find and list, never fix; Mode 4 is never used). c360
      compares its own ESC findings with Locksmith's on the AD CS hardening page. The script is a pinned copy,
      data\tools\Invoke-Locksmith.ps1, fetched once with -GetLocksmith and checked against a SHA-256 on every run. It
      is passed in as text and run from memory; nothing is installed on the CA. Locksmith needs the ActiveDirectory
      PowerShell module on the CA: when the CA lacks it, the run is skipped and the page says so (c360 never installs
      RSAT, and Locksmith's own RSAT install is never reached).
  Result: data\inbox\adcsaudit-<COMPUTER>-<target>.json. Nothing is changed in Active Directory, on the CA or in IIS.
  c360 turns it into the AD CS hardening, Issued certificates review, CA hierarchy and health, and Findings pages.

  -Scheduled  audit only the targets that are due (once a day after 04:23) or that someone asked to run from the
              c360 page; this is what the scheduled task runs every 15 minutes.
  -Target     audit only these target ids.   -VMName  audit one VM now, outside the list.
  -Server     audit one CA over the network now, outside the list, with the login in vault secret -Secret
              (default C360_CA_READ_SECRET, else ca-read).
  Network mode needs on the CA: the login can read the winreg key (remote registry) and the CertEnroll share, and has
  the CA's Read permission (Request Certificates implies it; Authenticated Users have it by default). Not readable
  from outside the CA: Extended Protection on IIS (shown as Unknown) and the Windows audit policy (auditpol). On this
  computer the CA database view needs the Certificate Services tools (Rsat.CertificateServices.Tools).
  -Local      run the reads on THIS computer (a domain-joined CA server), writing into -Inbox.
  -GetLocksmith  download the pinned Locksmith script into data\tools (checks its SHA-256), then stop.
  -NoLocksmith   skip the Locksmith cross-check on this run.
  -Install    register the scheduled task "c360 AD CS audit" (every 15 minutes, as you; elevated when you run -Install
              elevated, which only Hyper-V targets need). Daily audits stay daily; a target added or "Run now" on the
              page is audited within 15 minutes.
  Needs: PowerShell 7 on the Docker host. Hyper-V targets also need it as administrator (or Hyper-V Administrators).
.EXAMPLE
  pwsh -File .\tools\Invoke-C360AdcsAudit.ps1
  pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -Install
#>
[CmdletBinding()]
param(
    [string]$VMName,      # one VM now, outside the targets list (uses C360_CA_ADMIN_SECRET)
    [string]$Server,      # one CA now over the network (its DNS name), outside the targets list (uses -Secret)
    [string]$Secret,      # vault secret holding the login for -Server (default C360_CA_READ_SECRET, else ca-read)
    [string]$NetChild,    # internal: the target id this process audits with the target's network login
    [string[]]$Target,    # target ids from the list (default: every enabled target)
    [string]$Vault,       # default: C360_SECRET_VAULT, else c360
    [string]$User,        # default: C360_CA_ADMIN_USER
    [switch]$Local,
    [switch]$Install,
    [switch]$Scheduled,
    [switch]$GetLocksmith,
    [switch]$NoLocksmith,
    [int]$IssuedDays = 30,
    [int]$IssuedMax = 5000,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$Inbox,
    [string]$TaskName = 'c360 AD CS audit'
)
$ErrorActionPreference = 'Stop'
$dotenv = @{}
$envPath = Join-Path $Repo '.env'
if (Test-Path $envPath) { foreach ($line in Get-Content $envPath) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ? $dotenv.C360_SECRET_VAULT : 'c360')
$User = $User ? $User : $dotenv.C360_CA_ADMIN_USER
$AdminSecret = $dotenv.C360_CA_ADMIN_SECRET ? $dotenv.C360_CA_ADMIN_SECRET : 'ca-admin'
if (-not $Inbox) { $Inbox = $env:C360_INBOX ? $env:C360_INBOX : (Join-Path $Repo 'data\inbox') }
$Shared = Join-Path $Repo 'data\tests'   # shared with the container (/data/tests): targets, run requests, run state
$TargetsFile = Join-Path $Shared 'adcs-targets.json'
$StateFile = Join-Path $Shared 'adcs-targets.state.json'
$RequestsFile = Join-Path $Shared 'adcs-run-requests.json'
# Locksmith (third party, MIT): one pinned commit of its single-file script. Bump all three together after reading the diff.
$LocksmithCommit = 'dcd014dd7f1ad5b09353ec53c99fe1102e25e81c'
$LocksmithSha256 = 'B13C76EDC547085804B1073655FECAE22236A6350E0B2D87C985BA45AACE23A5'
$LocksmithUrl = "https://raw.githubusercontent.com/jakehildreth/Locksmith/$LocksmithCommit/Invoke-Locksmith.ps1"
$LocksmithFile = Join-Path $Repo 'data\tools\Invoke-Locksmith.ps1'
if ($GetLocksmith) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LocksmithFile) | Out-Null
    $tmp = "$LocksmithFile.download"
    Invoke-WebRequest -Uri $LocksmithUrl -OutFile $tmp -UseBasicParsing
    $got = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
    if ($got -ne $LocksmithSha256) { Remove-Item -LiteralPath $tmp -Force; throw "Locksmith download has SHA-256 $got, expected $LocksmithSha256. Not saved." }
    Move-Item -LiteralPath $tmp -Destination $LocksmithFile -Force
    Write-Host "Saved Locksmith (commit $($LocksmithCommit.Substring(0, 7)), SHA-256 checked) to $LocksmithFile" -ForegroundColor Green
    Write-Host "Check: (Get-FileHash '$LocksmithFile').Hash -eq '$LocksmithSha256'"
    return
}
$isAdmin = $IsWindows -and ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Install) {
    if (-not $isAdmin) { Write-Host 'Not elevated: the task runs without elevation, which is enough for network and local targets (Hyper-V targets need an elevated -Install).' -ForegroundColor Yellow }
    $pwsh = (Get-Process -Id $PID).Path
    $arg = "-NoProfile -NonInteractive -WindowStyle Hidden -File `"$(Join-Path $Repo 'tools\Invoke-C360AdcsAudit.ps1')`" -Repo `"$Repo`" -Scheduled"
    . (Join-Path $PSScriptRoot 'C360.TaskAction.ps1')   # conhost --headless: no console window on the desktop
    $action = New-C360TaskAction -Execute $pwsh -Argument $arg -WorkingDirectory $Repo
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddMinutes(8) -RepetitionInterval (New-TimeSpan -Minutes 15)
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel $(if ($isAdmin) { 'Highest' } else { 'Limited' })
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 45) -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'c360: read-only AD CS audit (templates, issued certificates, CA health) of every target in data\tests\adcs-targets.json; daily per target, or on request from the c360 page' -Force | Out-Null
    Write-Host "Scheduled task '$TaskName': checks every 15 minutes as $env:USERNAME$(if ($isAdmin) { ' (elevated)' }); each target is audited once a day after 04:23, or within 15 minutes of 'Run now'." -ForegroundColor Green
    Write-Host "Check: Get-ScheduledTaskInfo -TaskName '$TaskName'"
    if (-not ($VMName -or $Server -or $Target -or $Local)) { return }
}

# ---- The audit: runs INSIDE the CA (PowerShell Direct, Windows PowerShell 5.1) or here with -Local. Reads only. ----
# Written for Windows PowerShell 5.1: no ?? or ternary operators. Returns one JSON string.
$audit = {
    param($Opt)
    if (-not $Opt) { $Opt = @{ issuedDays = 30; issuedMax = 5000; checkUrls = $true } }
    $ErrorActionPreference = 'Stop'
    $errors = New-Object System.Collections.ArrayList
    # Network mode ($Opt.server = the CA's DNS name): this computer reads the CA over the network instead of running
    # inside it. LDAP goes to $Opt.domain, the CA's registry is read over remote registry (SMB), its CRL files from the
    # CertEnroll share, its database over the CA's own RPC interface, and IIS is checked with plain HTTP requests.
    # The caller runs this in a process whose network logons use the target's login (no remoting, nothing written).
    $remote = [bool]$Opt.server
    $caHost = $(if ($remote) { ([string]$Opt.server).Split('.')[0].ToUpperInvariant() } else { $env:COMPUTERNAME })
    $ldapBase = $(if ($remote -and $Opt.domain) { "LDAP://$($Opt.domain)/" } else { 'LDAP://' })
    function Get-De([string]$dn) { [adsi]"$ldapBase$dn" }
    $out = [ordered]@{ schema = 'c360.adcs/1'; collectedFrom = $caHost; forest = $null; templates = @(); cas = @(); containers = @(); oidGroupLinks = @(); pki = @(); health = $null; issued = $null }
    if ($remote) { $out.readFrom = $env:COMPUTERNAME }
    $ADR = [System.DirectoryServices.ActiveDirectoryRights]
    $sidNames = @{}
    $netbios = $null
    function Get-SidName($sid) {
        if ($sidNames.ContainsKey($sid)) { return $sidNames[$sid] }
        $n = $null
        try { $n = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
        # A computer outside the domain cannot translate domain SIDs: look the account up in AD instead.
        if (-not $n -and $remote) {
            try {
                $o = Get-De "<SID=$sid>"; $sam = [string]$o.Properties['sAMAccountName'][0]
                if ($sam) { $n = $(if ($netbios) { "$netbios\$sam" } else { $sam }) }
            } catch { }
        }
        $sidNames[$sid] = $n
        $n
    }
    $hklm = $null
    if ($remote) {
        try { $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [string]$Opt.server) }
        catch {
            $why = $(if ($_.Exception.Message -match 'network path was not found') { 'this computer cannot resolve or reach the CA over SMB (DNS, or TCP 445 blocked)' } else { "the login needs read on the CA's winreg key, and the Remote Registry service must run" })
            [void]$errors.Add("remote registry on $($Opt.server): $($_.Exception.Message) ($why)")
        }
    }
    # One registry key's values (path below HKLM), here or on the CA. Throws when the key is missing or unreadable.
    function Get-RegItem([string]$sub) {
        if (-not $remote) { return Get-ItemProperty -Path "HKLM:\$sub" -ErrorAction Stop }
        if (-not $hklm) { throw "remote registry not open" }
        $k = $hklm.OpenSubKey($sub)
        if (-not $k) { throw "registry key HKLM\$sub not found or not readable on $($Opt.server)" }
        try { $h = [ordered]@{}; foreach ($v in $k.GetValueNames()) { if ($v) { $h[$v] = $k.GetValue($v) } }; [pscustomobject]$h } finally { $k.Close() }
    }
    function Test-RegItem([string]$sub) { try { [void](Get-RegItem $sub); $true } catch { $false } }
    # Network mode: web enrollment (/certsrv) and the enrollment web services the CA publishes in AD
    # (msPKI-Enrollment-Servers), checked with one unauthenticated GET each over HTTP and HTTPS. It shows whether plain
    # HTTP answers, whether SSL is required (403) and which logins IIS offers. Extended Protection cannot be seen from
    # outside the CA, so it is reported as Unknown (run the audit on the CA with -Local to read it).
    function Get-HttpAnswer([string]$url) {
        $r = @{ answered = $false; status = $null; auth = @() }
        try {
            $req = [System.Net.HttpWebRequest]::Create($url); $req.Timeout = 8000; $req.Method = 'GET'; $req.AllowAutoRedirect = $false
            try { $resp = $req.GetResponse() } catch [System.Net.WebException] {
                $resp = $_.Exception.Response
                if (-not $resp) {
                    # A TLS failure still proves an HTTPS listener (the CA's web certificate may not be trusted here).
                    if ([string]$_.Exception.Status -match 'TrustFailure|SecureChannelFailure') { $r.answered = $true; $r.status = 'tls' }
                    return $r
                }
            }
            $r.status = [int]$resp.StatusCode
            $r.answered = $r.status -ne 404
            $r.auth = @($resp.Headers.GetValues('WWW-Authenticate') | Where-Object { $_ } | ForEach-Object { ($_ -split '\s+')[0] })
            $resp.Close()
        } catch { }
        $r
    }
    function Get-WebByHttp([string]$dnsName, $cesList) {
        $web = @{ installed = $false; apps = @(); source = 'http' }
        if (-not $dnsName) { return $web }
        $todo = @(@{ path = '/CertSrv'; kind = 'webenrollment'; hostName = $dnsName; urlPath = '/certsrv/' })
        foreach ($c in @($cesList)) {
            $u = @(([string]$c) -split "`r?`n" | Where-Object { $_ -match '^https?://' }) | Select-Object -First 1
            if ($u) { try { $uri = [uri]$u; $todo += @{ path = $uri.AbsolutePath; kind = 'ces'; hostName = $uri.Host; urlPath = $uri.AbsolutePath } } catch { } }
        }
        foreach ($t in $todo) {
            $h = Get-HttpAnswer "http://$($t.hostName)$($t.urlPath)"
            $s = Get-HttpAnswer "https://$($t.hostName)$($t.urlPath)"
            if (-not $h.answered -and -not $s.answered) { continue }
            $web.installed = $true
            $web.apps += @{ path = $t.path; site = ''; kind = $t.kind; http = $h.answered; https = $s.answered
                sslRequired = (-not $h.answered -or $h.status -eq 403); epa = 'Unknown'; providers = @(@($h.auth) + @($s.auth) | Select-Object -Unique) }
        }
        $web
    }
    function Get-One($p, $n) { if ($p.Contains($n) -and $p[$n].Count) { $p[$n][0] } else { $null } }
    function Get-Many($p, $n) { if ($p.Contains($n)) { @($p[$n] | ForEach-Object { [string]$_ }) } else { @() } }
    try {
        $rootDse = Get-De 'RootDSE'
        $config = [string]$rootDse.configurationNamingContext
        $schemaNc = [string]$rootDse.schemaNamingContext
        # [adsi] binds lazily: a domain that cannot be found shows up as empty values, not an exception.
        if (-not $config) { throw "no answer from $(if ($remote) { $Opt.domain } else { 'the domain' }) (check that this computer resolves it in DNS and reaches a DC on port 389)" }
    } catch {
        [void]$errors.Add("Active Directory not reachable from $($env:COMPUTERNAME): $($_.Exception.Message)")
        $out.errors = @($errors); return ($out | ConvertTo-Json -Depth 10 -Compress)
    }
    $pks = "CN=Public Key Services,CN=Services,$config"
    try {
        if ($remote) {
            $ctx = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Domain', [string]$Opt.domain)
            $f = [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($ctx).Forest
        } else { $f = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest() }
        $out.forest = @{ name = $f.Name; domains = @($f.Domains | ForEach-Object { $_.Name }) }
    } catch { [void]$errors.Add("forest: $($_.Exception.Message)") }
    if ($remote) {
        try {
            $dnc = [string]$rootDse.defaultNamingContext
            $s = New-Object System.DirectoryServices.DirectorySearcher((Get-De "CN=Partitions,$config"), "(&(nCName=$dnc)(nETBIOSName=*))", [string[]]@('nETBIOSName'))
            $r = $s.FindOne(); if ($r) { $netbios = [string]$r.Properties['netbiosname'][0] }
        } catch { }
    }

    # Rights GUIDs are named from the forest's own Extended-Rights container and schema (nothing hard-coded).
    $guidNames = @{}
    function Get-GuidName([guid]$g) {
        if ($g -eq [guid]::Empty) { return '' }
        $k = $g.ToString()
        if ($guidNames.ContainsKey($k)) { return $guidNames[$k] }
        $n = $null
        try {
            $s = New-Object System.DirectoryServices.DirectorySearcher((Get-De "CN=Extended-Rights,$config"), "(rightsGuid=$k)", [string[]]@('cn'))
            $r = $s.FindOne(); if ($r) { $n = [string]$r.Properties['cn'][0] }
            if (-not $n) {
                $hex = ($g.ToByteArray() | ForEach-Object { '\' + $_.ToString('x2') }) -join ''
                $s = New-Object System.DirectoryServices.DirectorySearcher((Get-De $schemaNc), "(schemaIDGUID=$hex)", [string[]]@('lDAPDisplayName'))
                $r = $s.FindOne(); if ($r) { $n = [string]$r.Properties['ldapdisplayname'][0] }
            }
        } catch { }
        if (-not $n) { $n = $k }
        $guidNames[$k] = $n
        $n
    }
    function Test-All($r, $flag) { ($r -band $flag) -eq $flag }
    # Owner and permissions of one AD object, as { sid, name, type, rights[] } (inherit-only entries skipped).
    function Get-ObjectAcl($de) {
        $sd = $de.ObjectSecurity
        $owner = $null
        try { $o = $sd.GetOwner([System.Security.Principal.SecurityIdentifier]); $owner = @{ sid = $o.Value; name = (Get-SidName $o.Value) } } catch { }
        $aces = @(foreach ($a in $sd.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($a.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            $r = $a.ActiveDirectoryRights; $rights = @()
            if (Test-All $r $ADR::GenericAll) { $rights += 'GenericAll' } else {
                $gw = Test-All $r $ADR::GenericWrite
                if ($gw) { $rights += 'GenericWrite' }
                if ($r -band $ADR::WriteDacl) { $rights += 'WriteDacl' }
                if ($r -band $ADR::WriteOwner) { $rights += 'WriteOwner' }
                if (-not $gw -and ($r -band $ADR::WriteProperty)) { $n = Get-GuidName $a.ObjectType; $rights += $(if ($n) { "WriteProperty:$n" } else { 'WriteProperty' }) }
                if ($r -band $ADR::ExtendedRight) {
                    switch (Get-GuidName $a.ObjectType) { '' { $rights += 'AllExtendedRights' } 'Certificate-Enrollment' { $rights += 'Enroll' } 'Certificate-AutoEnrollment' { $rights += 'AutoEnroll' } }
                }
            }
            if ($rights.Count) { @{ sid = $a.IdentityReference.Value; name = (Get-SidName $a.IdentityReference.Value); type = [string]$a.AccessControlType; rights = @($rights) } }
        })
        @{ owner = $owner; aces = $aces }
    }

    # ---- Certificate templates ----
    try {
        foreach ($t in (Get-De "CN=Certificate Templates,$pks").Children) {
            try {
                $p = $t.Properties; $acl = Get-ObjectAcl $t
                $out.templates += @{ name = [string](Get-One $p 'cn'); displayName = [string](Get-One $p 'displayName'); schemaVersion = (Get-One $p 'msPKI-Template-Schema-Version'); oid = [string](Get-One $p 'msPKI-Cert-Template-OID')
                    nameFlag = (Get-One $p 'msPKI-Certificate-Name-Flag'); enrollmentFlag = (Get-One $p 'msPKI-Enrollment-Flag'); privateKeyFlag = (Get-One $p 'msPKI-Private-Key-Flag')
                    raSignature = (Get-One $p 'msPKI-RA-Signature'); ekus = @(Get-Many $p 'pKIExtendedKeyUsage'); appPolicies = @(Get-Many $p 'msPKI-Certificate-Application-Policy')
                    issuancePolicies = @(Get-Many $p 'msPKI-Certificate-Policy'); owner = $acl.owner; aces = $acl.aces
                    keySpec = (Get-One $p 'pKIDefaultKeySpec'); minKeySize = (Get-One $p 'msPKI-Minimal-Key-Size')
                    keyUsage = $(if ($ku = Get-One $p 'pKIKeyUsage') { if ($ku -is [byte[]]) { [int]$ku[0] } else { $null } } else { $null })
                    raAppPolicies = [string](Get-One $p 'msPKI-RA-Application-Policies') }
            } catch { [void]$errors.Add("template $($t.Name): $($_.Exception.Message)") }
        }
    } catch { [void]$errors.Add("certificate templates: $($_.Exception.Message)") }

    # ---- This computer's CA (registry), matched to its enrollment service below ----
    $localCa = $null
    $cfgKey = 'SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    if (Test-RegItem $cfgKey) {
        try {
            $activeCa = (Get-RegItem $cfgKey).Active
            $caKey = "$cfgKey\$activeCa"
            $ci = Get-RegItem $caKey
            $security = @()
            if ($ci.Security) {
                $raw = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$ci.Security), 0
                $security = @(foreach ($ace in $raw.DiscretionaryAcl) {
                    $m = $ace.AccessMask; $rights = @()
                    if ($m -band 0x1) { $rights += 'ManageCA' }; if ($m -band 0x2) { $rights += 'ManageCertificates' }; if ($m -band 0x4) { $rights += 'Auditor' }
                    if ($m -band 0x8) { $rights += 'Operator' }; if ($m -band 0x100) { $rights += 'Read' }; if ($m -band 0x200) { $rights += 'Enroll' }
                    $sid = $ace.SecurityIdentifier.Value
                    if ($rights.Count) { @{ sid = $sid; name = (Get-SidName $sid); type = $(if ([string]$ace.AceQualifier -eq 'AccessDenied') { 'Deny' } else { 'Allow' }); rights = @($rights) } }
                })
            }
            $pmKey = "$caKey\PolicyModules"
            $pm = Get-RegItem "$pmKey\$((Get-RegItem $pmKey).Active)"
            $localCa = @{ name = [string]$activeCa; commonName = [string]$ci.CommonName; editFlags = $pm.EditFlags; interfaceFlags = $ci.InterfaceFlags
                disableExtensions = @($pm.DisableExtensionList | Where-Object { $_ }); security = $security }
        } catch { [void]$errors.Add("CA registry on ${caHost}: $($_.Exception.Message)") }
        # IIS: web enrollment (/CertSrv) and enrollment web service (*_CES_*) applications. appcmd list only.
        $web = @{ installed = $false; apps = @() }
        $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
        if ($remote) { $web = $null }   # filled from AD and HTTP checks once the enrollment service is known (below)
        elseif (Test-Path $appcmd) {
            try {
                $web.installed = $true
                $appsXml = [xml]((& $appcmd list app /xml) -join '')
                $sitesXml = [xml]((& $appcmd list site /xml) -join '')
                foreach ($a in @($appsXml.appcmd.APP)) {
                    if (-not $a) { continue }
                    $path = [string]$a.path; $siteName = [string]$a.'SITE.NAME'; $appName = [string]$a.'APP.NAME'
                    $kind = $null
                    if ($path -ieq '/CertSrv') { $kind = 'webenrollment' } elseif ($path -match '_CES_') { $kind = 'ces' }
                    if (-not $kind) { continue }
                    $site = @($sitesXml.appcmd.SITE) | Where-Object { $_.'SITE.NAME' -eq $siteName } | Select-Object -First 1
                    $bindings = [string]$site.bindings
                    $acc = [xml]("<r>$((& $appcmd list config $appName /section:system.webServer/security/access) -join '')</r>")
                    $ssl = [string]$acc.r.'system.webServer'.security.access.sslFlags
                    $wa = [xml]("<r>$((& $appcmd list config $appName /section:system.webServer/security/authentication/windowsAuthentication) -join '')</r>")
                    $w = $wa.r.'system.webServer'.security.authentication.windowsAuthentication
                    $epa = 'None'; $providers = @()
                    if ($w) {
                        if ($w.extendedProtection -and $w.extendedProtection.tokenChecking) { $epa = [string]$w.extendedProtection.tokenChecking }
                        if ([string]$w.enabled -eq 'true' -and $w.providers) { $providers = @($w.providers.add | ForEach-Object { [string]$_.value }) }
                    }
                    $web.apps += @{ path = $path; site = $siteName; kind = $kind; http = ($bindings -match '(^|,)http/'); https = ($bindings -match '(^|,)https/')
                        sslRequired = ($ssl -match '\bSsl'); epa = $epa; providers = @($providers) }
                }
            } catch { [void]$errors.Add("IIS on $($env:COMPUTERNAME): $($_.Exception.Message)") }
        }
        $msv = try { Get-RegItem 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' } catch { $null }
        $lsa = try { Get-RegItem 'SYSTEM\CurrentControlSet\Control\Lsa' } catch { $null }
        if ($localCa) { $localCa.web = $web; $localCa.ntlm = @{ restrictReceiving = $msv.RestrictReceivingNTLMTraffic; lmCompatibilityLevel = $lsa.LmCompatibilityLevel } }
    } elseif ($remote -and $hklm) { [void]$errors.Add("$caHost CA registry not readable over remote registry: only Active Directory was read. Grant the login read on the CA's winreg key (README, AD CS audit).") }
    else { [void]$errors.Add("$($env:COMPUTERNAME) is not a CA (no CertSvc configuration): only Active Directory was read") }

    # ---- Enrollment services (every CA in the forest) ----
    $fqdn = $(if ($remote) { [string]$Opt.server } else { try { [System.Net.Dns]::GetHostEntry('').HostName } catch { $env:COMPUTERNAME } })
    $matched = $false
    try {
        foreach ($e in (Get-De "CN=Enrollment Services,$pks").Children) {
            $p = $e.Properties; $acl = Get-ObjectAcl $e
            $name = [string](Get-One $p 'cn'); $dns = [string](Get-One $p 'dNSHostName')
            $ca = @{ name = $name; dnsHostName = $dns; domain = $(if ($dns -match '^[^.]+\.(.+)$') { $Matches[1] } else { $null }); published = @(Get-Many $p 'certificateTemplates')
                owner = $acl.owner; aces = $acl.aces; local = $false }
            if ($localCa -and ($name -ieq $localCa.name -or $name -ieq $localCa.commonName -or ($dns -and $dns -ieq $fqdn))) {
                $matched = $true; $ca.local = $true
                if ($remote) { $localCa.web = Get-WebByHttp $dns $(Get-Many $p 'msPKI-Enrollment-Servers') }
                foreach ($k in 'editFlags', 'interfaceFlags', 'disableExtensions', 'security', 'web', 'ntlm') { $ca[$k] = $localCa[$k] }
            }
            $out.cas += $ca
        }
    } catch { [void]$errors.Add("enrollment services: $($_.Exception.Message)") }
    if ($localCa -and -not $matched) { [void]$errors.Add("the CA on $caHost ($($localCa.name)) has no enrollment service object in Active Directory") }

    # ---- PKI containers (ESC5) and issuance policies linked to groups (ESC13) ----
    foreach ($c in @(@('Public Key Services', $pks), @('Certificate Templates', "CN=Certificate Templates,$pks"), @('Enrollment Services', "CN=Enrollment Services,$pks"),
            @('Certification Authorities', "CN=Certification Authorities,$pks"), @('NTAuthCertificates', "CN=NTAuthCertificates,$pks"), @('AIA', "CN=AIA,$pks"), @('OID', "CN=OID,$pks"))) {
        try { $de = Get-De $c[1]; [void]$de.Guid; $acl = Get-ObjectAcl $de; $out.containers += @{ name = $c[0]; owner = $acl.owner; aces = $acl.aces } }
        catch { [void]$errors.Add("container $($c[0]): $($_.Exception.Message)") }
    }
    try {
        $s = New-Object System.DirectoryServices.DirectorySearcher((Get-De "CN=OID,$pks"), '(msDS-OIDToGroupLink=*)', [string[]]@('msPKI-Cert-Template-OID', 'displayName', 'msDS-OIDToGroupLink'))
        foreach ($r in $s.FindAll()) {
            $g = [string]$r.Properties['msds-oidtogrouplink'][0]
            $out.oidGroupLinks += @{ oid = [string]$r.Properties['mspki-cert-template-oid'][0]; name = [string]$r.Properties['displayname'][0]; group = $(if ($g -match '^CN=([^,]+)') { $Matches[1] } else { $g }) }
        }
    } catch { [void]$errors.Add("issuance policy links: $($_.Exception.Message)") }


    # ---- Certificates the forest trusts or publishes (CA hierarchy) ----
    function Get-UrlList($x, $oid) {
        $list = @()
        foreach ($e in $x.Extensions) {
            if ($e.Oid.Value -ne $oid) { continue }
            $method = 'cdp'
            foreach ($line in ($e.Format($true) -split "`r?`n")) {
                if ($line -match 'Access Method=') { $method = $(if ($line -match '1\.3\.6\.1\.5\.5\.7\.48\.1|On-line Certificate Status') { 'ocsp' } else { 'caIssuers' }) }
                # AD CS puts the CA name in its URLs, spaces included. Windows then shows the address twice:
                # "URL=http://host/pki/My CA.crl (http://host/pki/My%20CA.crl)". Keep the encoded one when it is there.
                if ($line -match 'URL=(.+?)(?:\s+\((\S+)\))?\s*$') { $list += @{ url = $(if ($Matches[2]) { $Matches[2] } else { $Matches[1] }); method = $method } }
            }
        }
        $list
    }
    function Get-CertFacts($x) {
        $ks = $null; try { $ks = $x.PublicKey.Key.KeySize } catch { }
        if (-not $ks) { try { $ks = $x.PublicKey.EncodedKeyValue.RawData.Length * 8 } catch { } }
        @{ subject = $x.Subject; issuer = $x.Issuer; thumbprint = $x.Thumbprint; serial = $x.SerialNumber
            notBefore = $x.NotBefore.ToUniversalTime().ToString('o'); notAfter = $x.NotAfter.ToUniversalTime().ToString('o')
            keyAlgorithm = $(if ($x.PublicKey.Oid.FriendlyName) { $x.PublicKey.Oid.FriendlyName } else { $x.PublicKey.Oid.Value }); keySize = $ks
            signatureAlgorithm = $(if ($x.SignatureAlgorithm.FriendlyName) { $x.SignatureAlgorithm.FriendlyName } else { $x.SignatureAlgorithm.Value })
            cdp = @(Get-UrlList $x '2.5.29.31'); aia = @(Get-UrlList $x '1.3.6.1.5.5.7.1.1') }
    }
    $pkiSeen = @{}
    $pkiX = @{}   # thumbprint -> certificate, so network mode can find the CA's own certificates
    function Add-PkiCert([byte[]]$bytes, [string]$where) {
        try {
            $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $bytes)
            if ($pkiSeen.ContainsKey($x.Thumbprint)) { $pkiSeen[$x.Thumbprint].where += $where; return }
            $f = Get-CertFacts $x; $f.where = @($where)
            $pkiSeen[$x.Thumbprint] = $f; $pkiX[$x.Thumbprint] = $x
        } catch { [void]$errors.Add("certificate in ${where}: $($_.Exception.Message)") }
    }
    foreach ($c in @(@('Certification Authorities', 'root'), @('AIA', 'aia'))) {
        try { foreach ($o in (Get-De "CN=$($c[0]),$pks").Children) { foreach ($b in @($o.Properties['cACertificate'])) { if ($b) { Add-PkiCert ([byte[]]$b) $c[1] } } } }
        catch { [void]$errors.Add("CA certificates in $($c[0]): $($_.Exception.Message)") }
    }
    try { foreach ($b in @((Get-De "CN=NTAuthCertificates,$pks").Properties['cACertificate'])) { if ($b) { Add-PkiCert ([byte[]]$b) 'ntauth' } } }
    catch { [void]$errors.Add("NTAuthCertificates: $($_.Exception.Message)") }
    try { foreach ($o in (Get-De "CN=Enrollment Services,$pks").Children) { foreach ($b in @($o.Properties['cACertificate'])) { if ($b) { Add-PkiCert ([byte[]]$b) "enrollment:$([string](Get-One $o.Properties 'cn'))" } } } }
    catch { [void]$errors.Add("enrollment service certificates: $($_.Exception.Message)") }

    # ---- CRL reading: thisUpdate / nextUpdate straight from the DER (no locale-dependent certutil text) ----
    function Get-DerHeader([byte[]]$b, [int]$p) {
        $len = [int]$b[$p + 1]; $h = 2
        if ($len -band 0x80) { $n = $len -band 0x7f; $len = 0; for ($i = 0; $i -lt $n; $i++) { $len = $len * 256 + [int]$b[$p + 2 + $i] }; $h += $n }
        @{ tag = [int]$b[$p]; len = $len; start = $p + $h }
    }
    function Get-CrlFacts([byte[]]$b) {
        if ($b.Length -gt 10 -and $b[0] -eq 0x2D) {   # PEM
            $t = [Text.Encoding]::ASCII.GetString($b) -replace '-----[^-]+-----', '' -replace '\s', ''
            $b = [Convert]::FromBase64String($t)
        }
        $outer = Get-DerHeader $b 0
        $tbs = Get-DerHeader $b $outer.start
        $p = $tbs.start
        $h = Get-DerHeader $b $p
        if ($h.tag -eq 0x02) { $p = $h.start + $h.len }                 # version
        $h = Get-DerHeader $b $p; $p = $h.start + $h.len                # signature algorithm
        $h = Get-DerHeader $b $p; $p = $h.start + $h.len                # issuer
        $times = @()
        for ($k = 0; $k -lt 2; $k++) {
            $h = Get-DerHeader $b $p
            if ($h.tag -ne 0x17 -and $h.tag -ne 0x18) { break }
            $s = [Text.Encoding]::ASCII.GetString($b, $h.start, $h.len).TrimEnd('Z')
            $fmt = $(if ($h.tag -eq 0x17) { 'yyMMddHHmmss' } else { 'yyyyMMddHHmmss' })
            $times += [datetime]::ParseExact($s, $fmt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal').ToString('o')
            $p = $h.start + $h.len
        }
        $delta = $false
        for ($i = 0; $i -lt $b.Length - 4; $i++) { if ($b[$i] -eq 0x06 -and $b[$i + 1] -eq 0x03 -and $b[$i + 2] -eq 0x55 -and $b[$i + 3] -eq 0x1D -and $b[$i + 4] -eq 0x1B) { $delta = $true; break } }
        @{ thisUpdate = $(if ($times.Count -gt 0) { $times[0] } else { $null }); nextUpdate = $(if ($times.Count -gt 1) { $times[1] } else { $null }); delta = $delta; bytes = $b.Length }
    }
    # One CDP / AIA / OCSP address, fetched from the CA: HTTP GET (8 s timeout) or an LDAP read. Nothing is written.
    function Test-PkiUrl([string]$url, [string]$kind, [string]$from) {
        $r = @{ url = $url; kind = $kind; from = $from; ok = $false; status = $null; error = $null }
        try {
            $bytes = $null
            if ($url -match '^https?://') {
                $req = [System.Net.HttpWebRequest]::Create($url); $req.Timeout = 8000; $req.ReadWriteTimeout = 8000; $req.Method = 'GET'
                try { $resp = $req.GetResponse() }
                catch [System.Net.WebException] {
                    if ($kind -eq 'ocsp' -and $_.Exception.Response) { $r.status = [int]$_.Exception.Response.StatusCode; $r.ok = $true; return $r }
                    throw
                }
                $r.status = [int]$resp.StatusCode
                $ms = New-Object System.IO.MemoryStream; $resp.GetResponseStream().CopyTo($ms); $resp.Close(); $bytes = $ms.ToArray()
            } elseif ($url -match '^ldap://[^/]*/([^?]+)\?([^?]+)') {
                $dn = [uri]::UnescapeDataString($Matches[1]); $attr = $Matches[2]
                $v = (Get-De $dn).Properties[$attr]
                if (-not $v -or -not $v.Count) { throw "attribute $attr is empty" }
                $bytes = [byte[]]$v[0]; $r.status = 'read'
            } else { $r.error = 'scheme not checked'; return $r }
            $r.ok = $true
            if ($kind -eq 'crl' -and $bytes) { $c = Get-CrlFacts $bytes; foreach ($k in 'thisUpdate', 'nextUpdate', 'delta', 'bytes') { $r[$k] = $c[$k] } }
        } catch { $r.error = $_.Exception.Message }
        $r
    }

    # ---- This CA: hierarchy facts, key storage, CRL schedule, roles, audit settings ----
    $caCertX = $null
    if ($localCa) {
        $h = [ordered]@{ ca = $localCa.commonName; caType = $ci.CAType; roleSeparation = $ci.RoleSeparationEnabled; auditFilter = $ci.AuditFilter
            validityPeriod = $ci.ValidityPeriod; validityUnits = $ci.ValidityPeriodUnits; crlPeriod = $ci.CRLPeriod; crlUnits = $ci.CRLPeriodUnits
            deltaPeriod = $ci.CRLDeltaPeriod; deltaUnits = $ci.CRLDeltaPeriodUnits; crlPublication = @($ci.CRLPublicationURLs | Where-Object { $_ }); aiaPublication = @($ci.CACertPublicationURLs | Where-Object { $_ })
            keyProvider = $null; keyProviderType = $null; keyAlgorithm = $null; hashAlgorithm = $null; caCerts = @(); crlFiles = @(); urls = @(); osAudit = $null
            osName = $null; osBuild = $null; osUbr = $null }
        try {   # Windows build, for the post-quantum (ML-DSA) minimum: Windows Server 2025 with KB5087539 = 26100.32860 or later
            $nt = Get-RegItem 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            $h.osName = [string]$nt.ProductName; $h.osBuild = [int]$nt.CurrentBuild; $h.osUbr = $(if ($null -ne $nt.UBR) { [int]$nt.UBR } else { $null })
        } catch { [void]$errors.Add("Windows version: $($_.Exception.Message)") }
        try {
            $csp = Get-RegItem "$caKey\CSP"
            $h.keyProvider = [string]$csp.Provider; $h.keyProviderType = $csp.ProviderType; $h.keyAlgorithm = [string]$csp.CNGPublicKeyAlgorithm
            $h.hashAlgorithm = $(if ($csp.CNGHashAlgorithm) { [string]$csp.CNGHashAlgorithm } else { [string]$csp.HashAlgorithm })
        } catch { [void]$errors.Add("CA key storage settings: $($_.Exception.Message)") }
        $hashes = @($ci.CACertHash | Where-Object { $_ })
        for ($i = 0; $i -lt $hashes.Count; $i++) {
            $t = ($hashes[$i] -replace '[^0-9A-Fa-f]', '').ToUpper()
            $x = $(if ($remote) { $pkiX[$t] } else { Get-Item "Cert:\LocalMachine\My\$t" -ErrorAction SilentlyContinue })
            if ($x) { $f = Get-CertFacts $x; $f.current = ($i -eq $hashes.Count - 1); $h.caCerts += $f; if ($f.current) { $caCertX = $x } }
            elseif ($remote) { if ($i -eq $hashes.Count - 1) { [void]$errors.Add("CA certificate $t is not published in Active Directory (enrollment service or AIA), so it was not read") } }
            else { [void]$errors.Add("CA certificate $t is not in the local machine store") }
        }
        try {
            $enroll = "$env:windir\System32\CertSrv\CertEnroll"
            if ($remote) {   # the CertEnroll share AD CS creates, else the admin share
                $enroll = @("\\$($Opt.server)\CertEnroll", "\\$($Opt.server)\C$\Windows\System32\CertSrv\CertEnroll") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if (-not $enroll) { throw "neither \\$($Opt.server)\CertEnroll nor the admin share is readable" }
            }
            foreach ($file in Get-ChildItem -LiteralPath $enroll -Filter '*.crl' -File -ErrorAction Stop) {
                try { $c = Get-CrlFacts ([IO.File]::ReadAllBytes($file.FullName)); $h.crlFiles += @{ name = $file.Name; thisUpdate = $c.thisUpdate; nextUpdate = $c.nextUpdate; delta = ($c.delta -or $file.BaseName.EndsWith('+')) } }
                catch { [void]$errors.Add("CRL file $($file.Name): $($_.Exception.Message)") }
            }
        } catch { [void]$errors.Add("CertEnroll folder: $($_.Exception.Message)") }
        if ($remote) { $h.osAuditNote = 'auditpol runs only on the CA itself; not read over the network' }
        else { try {
            $ap = @((& "$env:windir\system32\auditpol.exe" /get /subcategory:'{0CCE9221-69AE-11D9-BED3-505054503030}' /r) | Where-Object { $_ } | ConvertFrom-Csv)
            if ($ap.Count) { $h.osAudit = [string]$ap[0].'Inclusion Setting' }
        } catch { [void]$errors.Add("audit policy (auditpol): $($_.Exception.Message)") } }
        $out.health = $h
    }

    # ---- Issued certificates (CA database, read-only view; no private keys) ----
    $newest = $null
    if ($localCa) {
        $iss = [ordered]@{ ca = $localCa.commonName; days = [int]$Opt.issuedDays; truncated = $false; rows = @() }
        try {
            $view = New-Object -ComObject CertificateAuthority.View
            $view.OpenConnection("$fqdn\$($localCa.commonName)")
            $cols = @('RequestID', 'Request.RequesterName', 'Request.CallerName', 'Request.SubmittedWhen', 'Request.RequestAttributes', 'Request.DistinguishedName', 'CertificateTemplate', 'RawCertificate')
            $view.SetResultColumnCount($cols.Count)
            foreach ($c in $cols) { $view.SetResultColumn($view.GetColumnIndex(0, $c)) }
            $view.SetRestriction($view.GetColumnIndex(0, 'Request.Disposition'), 1, 0, 20)           # issued
            $view.SetRestriction($view.GetColumnIndex(0, 'NotAfter'), 8, 0, (Get-Date).AddDays(-[int]$Opt.issuedDays))   # valid, or expired lately
            $rows = $view.OpenView()
            $newestId = -1
            while ($rows.Next() -ne -1) {
                if ($iss.rows.Count -ge [int]$Opt.issuedMax) { $iss.truncated = $true; break }
                $col = $rows.EnumCertViewColumn(); $v = @{}
                while ($col.Next() -ne -1) { $n = $col.GetName(); try { $v[$n] = $col.GetValue(1) } catch { $v[$n] = $null } }
                [void][Runtime.InteropServices.Marshal]::ReleaseComObject($col)
                $row = @{ id = $v['RequestID']; requester = [string]$v['Request.RequesterName']; caller = [string]$v['Request.CallerName']; template = [string]$v['CertificateTemplate']
                    requestSubject = [string]$v['Request.DistinguishedName']; submitted = $(if ($v['Request.SubmittedWhen']) { ([datetime]$v['Request.SubmittedWhen']).ToString('s') } else { $null })
                    sanAttribute = (@(([string]$v['Request.RequestAttributes']) -split "`r?`n" | Where-Object { $_ -match '^\s*san\s*:' }) -join ' ').Trim()
                    subject = $null; serial = $null; thumbprint = $null; notBefore = $null; notAfter = $null; sans = @(); ekus = @(); ekuPresent = $false; sidExtension = $false }
                if ($v['RawCertificate']) {
                    try {
                        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String((([string]$v['RawCertificate']) -replace '\s', '')))
                        $row.subject = $x.Subject; $row.serial = $x.SerialNumber; $row.thumbprint = $x.Thumbprint
                        $row.notBefore = $x.NotBefore.ToUniversalTime().ToString('o'); $row.notAfter = $x.NotAfter.ToUniversalTime().ToString('o')
                        foreach ($e in $x.Extensions) {
                            switch ($e.Oid.Value) {
                                '2.5.29.17' { $row.sans = @(($e.Format($false) -split ',\s*(?=(?:Other Name|DNS Name|RFC822 Name|URL|IP Address|Directory Address|Registered ID)\b)') | Where-Object { $_ } | ForEach-Object { $_.Trim() }) }
                                '2.5.29.37' { $row.ekuPresent = $true; $row.ekus = @($e.EnhancedKeyUsages | ForEach-Object { $_.Value }) }
                                '1.3.6.1.4.1.311.25.2' { $row.sidExtension = $true }
                            }
                        }
                        if ([int]$row.id -gt $newestId) { $newestId = [int]$row.id; $newest = $x }
                    } catch { [void]$errors.Add("issued certificate request $($row.id): $($_.Exception.Message)") }
                }
                $iss.rows += $row
            }
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($rows)
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($view)
        } catch {
            $hint = $(if ($remote) { ' (on this computer the CA view needs the Certificate Services tools, RSAT: see the README, AD CS audit over the network)' } else { '' })
            [void]$errors.Add("CA database (issued certificates): $($_.Exception.Message)$hint")
        }
        $out.issued = $iss
    }

    # ---- CDP / AIA / OCSP checks from the CA: its own certificate (parent's CRL and certificate) and its newest issued one ----
    if ($out.health -and $Opt.checkUrls) {
        $todo = @()
        if ($caCertX) { foreach ($u in Get-UrlList $caCertX '2.5.29.31') { $todo += , @($u.url, 'crl', 'CA certificate') }; foreach ($u in Get-UrlList $caCertX '1.3.6.1.5.5.7.1.1') { $todo += , @($u.url, $(if ($u.method -eq 'ocsp') { 'ocsp' } else { 'cert' }), 'CA certificate') } }
        if ($newest) { foreach ($u in Get-UrlList $newest '2.5.29.31') { $todo += , @($u.url, 'crl', 'issued certificates') }; foreach ($u in Get-UrlList $newest '1.3.6.1.5.5.7.1.1') { $todo += , @($u.url, $(if ($u.method -eq 'ocsp') { 'ocsp' } else { 'cert' }), 'issued certificates') } }
        $done = @{}
        foreach ($t in $todo) { $k = "$($t[0])|$($t[2])"; if ($done.ContainsKey($k)) { continue }; $done[$k] = $true; $out.health.urls += Test-PkiUrl $t[0] $t[1] $t[2] }
    }
    $out.pki = @($pkiSeen.Values)

    $out.errors = @($errors)
    $out | ConvertTo-Json -Depth 10 -Compress
}

# ---- Locksmith cross-check: runs INSIDE the CA right after the audit (Windows PowerShell 5.1). Mode 2 only. ----
# The script arrives as text and runs from memory. Without the ActiveDirectory module it does not start, so Locksmith's
# own RSAT install is never reached. Its CSV goes to a temp folder that is deleted before returning. Returns JSON.
$locksmithRun = {
    param([string]$Text)
    $r = [ordered]@{ ran = $false; reason = ''; version = ''; computer = $env:COMPUTERNAME; issues = @() }
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        $r.reason = "Not run: Locksmith needs the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) on $($env:COMPUTERNAME). c360 does not install it."
        return ($r | ConvertTo-Json -Compress)
    }
    if ($Text -match "\`$Version = '([0-9.]+)'") { $r.version = $Matches[1] }
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('c360-locksmith-' + [guid]::NewGuid().ToString('N'))
    $finished = $false
    try {
        $sb = [scriptblock]::Create($Text.TrimStart([char]0xFEFF))
        # One-pass loop: Locksmith uses 'break' to stop early, which must end only this loop, not the whole run.
        foreach ($once in 1) { $null = & $sb -Mode 2 -Scans All -OutputPath $dir *>&1; $finished = $true }
        if (-not $finished) { $r.reason = 'Locksmith stopped early (for example Restricted Admin Mode); no results.' }
        else {
            $r.ran = $true
            $csv = Get-ChildItem -LiteralPath $dir -Filter '*ADCSIssues.CSV' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($csv) {
                $r.issues = @(Import-Csv -LiteralPath $csv.FullName | Select-Object -First 500 | ForEach-Object {
                    [ordered]@{ forest = [string]$_.Forest; technique = [string]$_.Technique; name = [string]$_.Name; issue = [string]$_.Issue; risk = [string]$_.Risk } })
            }
        }
    } catch { $r.ran = $false; $r.reason = "Locksmith failed: $($_.Exception.Message)" }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    $r | ConvertTo-Json -Depth 4 -Compress
}
function Get-LocksmithText {
    if ($NoLocksmith) { return @{ text = $null; reason = 'Not run: -NoLocksmith was given.' } }
    if (-not (Test-Path -LiteralPath $LocksmithFile)) { return @{ text = $null; reason = "Not run: Locksmith is not on $env:COMPUTERNAME yet. Fetch it once: pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -GetLocksmith" } }
    $h = (Get-FileHash -LiteralPath $LocksmithFile -Algorithm SHA256).Hash
    if ($h -ne $LocksmithSha256) { return @{ text = $null; reason = "Not run: $LocksmithFile has SHA-256 $h, not the pinned $LocksmithSha256. Fetch it again with -GetLocksmith." } }
    @{ text = (Get-Content -Raw -LiteralPath $LocksmithFile); reason = '' }
}

# ---- The targets list (data\tests\adcs-targets.json), its run state and the run requests from the c360 page ----
Import-Module (Join-Path $Repo 'collectors\C360.Collector.psm1') -Force
. (Join-Path $PSScriptRoot 'C360.LocalModules.ps1')   # modules on this computer before OneDrive copies
. (Join-Path $PSScriptRoot 'C360.NetOnly.ps1')
function Read-JsonFile($path) { if (Test-Path -LiteralPath $path) { try { return (Get-Content -Raw -LiteralPath $path) | ConvertFrom-Json -AsHashtable } catch { Write-Host "Problem: $path is not valid JSON: $($_.Exception.Message)" -ForegroundColor Yellow } }; $null }
function Write-JsonFile($path, $value) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
    $value | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$path.tmp" -Encoding utf8NoBOM
    Move-Item -LiteralPath "$path.tmp" -Destination $path -Force
}
function Get-TargetId([string]$s) { ($s.ToLowerInvariant() -replace '[^a-z0-9_.-]+', '-').Trim('-') }
$now = [datetimeoffset]::UtcNow

# First run: build the list from .env (the CA VMs set up before the list existed).
if (-not $Local -and -not $VMName -and -not $Server -and -not $NetChild -and -not (Test-Path -LiteralPath $TargetsFile)) {
    $seed = @()
    $stamp = $now.ToString('o')
    if ($dotenv.C360_CA_VM) { $seed += [ordered]@{ id = (Get-TargetId $dotenv.C360_CA_VM); name = $dotenv.C360_CA_VM; connect = 'hyperv'; vm = $dotenv.C360_CA_VM; secret = $AdminSecret; user = $User; owner = 'PKI team'; enabled = $true; addedAt = $stamp; addedBy = 'first run, from .env' } }
    foreach ($t in @(($dotenv.C360_ADCS_TARGETS ?? '') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $tVm, $tSecret = $t -split '=', 2
        if (-not $tSecret) { Write-Host "Problem: C360_ADCS_TARGETS entry '$t' is not VM=secret; left out." -ForegroundColor Yellow; continue }
        $seed += [ordered]@{ id = (Get-TargetId $tVm.Trim()); name = $tVm.Trim(); connect = 'hyperv'; vm = $tVm.Trim(); secret = $tSecret.Trim(); user = ''; owner = 'PKI team'; enabled = $true; addedAt = $stamp; addedBy = 'first run, from .env' }
    }
    if ($seed.Count) {
        Write-JsonFile $TargetsFile ([ordered]@{ targets = $seed })
        Write-Host "Made the AD CS targets list from .env: $(($seed | ForEach-Object id) -join ', ') -> $TargetsFile" -ForegroundColor Green
        # The default CA used to write adcsaudit-<COMPUTER>.json; it now writes adcsaudit-<COMPUTER>-<target>.json.
        $legacy = Join-Path $Inbox ("adcsaudit-{0}.json" -f ($env:C360_HOST ?? $env:COMPUTERNAME))
        if (Test-Path -LiteralPath $legacy) { Move-Item -LiteralPath $legacy -Destination "$legacy.replaced" -Force }   # kept, no longer read (*.json only)
    }
}

# The login for a target, from the vault on this computer (never typed, shown or written).
function Get-TargetCredential($T) {
    if (-not $T.secret) { throw "target '$($T.id)' names no vault secret." }
    $secret = if (Get-Command Get-Secret -ErrorAction SilentlyContinue) { Get-Secret -Vault $Vault -Name $T.secret -ErrorAction SilentlyContinue }
    if (-not $secret) { throw "No login in vault '$Vault' secret '$($T.secret)'. Store it once on $env:COMPUTERNAME: Set-Secret -Vault $Vault -Name '$($T.secret)' -Secret (Get-Credential)" }
    if ($secret -is [pscredential]) { return $secret }
    if ($T.secret -eq $AdminSecret -and ($T.user -or $User)) { return [pscredential]::new($(if ($T.user) { $T.user } else { $User }), $secret) }
    throw "Vault secret '$($T.secret)' is not a login (PSCredential). Only '$AdminSecret' (C360_CA_ADMIN_SECRET) may be a bare password. Store a login: Set-Secret -Vault $Vault -Name '$($T.secret)' -Secret (Get-Credential)"
}
function Get-TargetDomain($T) { if ($T.domain) { [string]$T.domain } elseif ([string]$T.server -match '^[^.]+\.(.+)$') { $Matches[1] } else { $null } }

function Invoke-AdcsTarget {
    param($T)   # @{ id; connect; vm; server; domain; secret; user; owner; name }
    $problems = @()
    $json = $null
    $opt = @{ issuedDays = $IssuedDays; issuedMax = $IssuedMax; checkUrls = $true }
    # Network target, first pass: start this script again as a process whose network logons use the target's login
    # (like runas /netonly). That process does the reads, writes the result and the run state, and exits 0 or 1.
    if ($T.connect -eq 'network' -and -not $NetChild) {
        try {
            if (-not $T.server) { throw "target '$($T.id)' names no CA server." }
            if (-not (Get-TargetDomain $T)) { throw "target '$($T.id)': give the CA server's full DNS name (for example ca01.contoso.example)." }
            $cred = Get-TargetCredential $T
            # Outside the domain, Kerberos cannot find a KDC for a short (NetBIOS) domain name, and LDAP then refuses
            # the login. DOMAIN\name becomes name@<target domain> (always valid: sAMAccountName@domain DNS name).
            if ($cred.UserName -match '^([^\\.]+)\\(.+)$') { $n = $Matches[2]; $cred = [pscredential]::new("$n@$(Get-TargetDomain $T)", $cred.Password) }
            Write-Host "AD CS audit of $($T.server) over the network as $($cred.UserName), read-only."
            $child = [ordered]@{ id = $T.id; name = $T.name; owner = $T.owner; connect = 'network'; server = $T.server; domain = (Get-TargetDomain $T) }
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($child | ConvertTo-Json -Compress)))
            $argv = @('-NoProfile', '-NonInteractive', '-File', $PSCommandPath, '-Repo', $Repo, '-Inbox', $Inbox, '-NetChild', $b64, '-IssuedDays', "$IssuedDays", '-IssuedMax', "$IssuedMax")
            if ($NoLocksmith) { $argv += '-NoLocksmith' }
            try { $code = Invoke-C360NetOnly -Credential $cred -FilePath (Get-Process -Id $PID).Path -ArgumentList $argv -WorkingDirectory $Repo }
            finally { $cred = $null }
            if ($code -eq -1) { throw "the audit of $($T.server) ran past 40 minutes and was stopped." }
            Write-Host "Audit of $($T.server) finished (exit $code); see the result file in $Inbox."
            return @{ ok = ($code -eq 0); delegated = $true; message = "exit $code" }
        } catch { return @{ ok = $false; forest = $null; message = "AD CS audit ($($T.id)): $($_.Exception.Message)" } }
    }
    $ls = Get-LocksmithText
    $lsJson = $null
    try {
        if ($T.connect -eq 'network') {
            # Second pass (this process): every network logon already uses the target's login.
            $opt.server = $T.server; $opt.domain = $T.domain
            Write-Host "Reading $($T.server) (Active Directory $($T.domain)) from $env:COMPUTERNAME, read-only."
            $json = & $audit $opt
            if ($json -and $ls.text) {
                Write-Host 'Locksmith cross-check from this computer (Mode 2, read-only).'
                $PSDefaultParameterValues['*-AD*:Server'] = $T.domain
                $lsJson = & $locksmithRun $ls.text
            }
        } elseif ($T.connect -eq 'local') {
            Write-Host "AD CS audit on this computer ($env:COMPUTERNAME), read-only."
            $json = & $audit $opt
            if ($json -and $ls.text) { Write-Host 'Locksmith cross-check (Mode 2, read-only).'; $lsJson = & $locksmithRun $ls.text }
        } else {
            if (-not $T.vm) { throw "target '$($T.id)' names no VM." }
            $vm = try { Get-VM -Name $T.vm -ErrorAction Stop } catch { $null }
            if (-not $vm) { throw "CA VM '$($T.vm)' not visible: run in PowerShell 7 as administrator (or as a member of Hyper-V Administrators)." }
            if ($vm.State -ne 'Running') { throw "CA VM '$($T.vm)' is $($vm.State). Start it, then run the audit again (the audit never starts or changes a VM)." }
            $cred = Get-TargetCredential $T
            $secret = $null
            Write-Host "AD CS audit inside CA VM $($T.vm) (PowerShell Direct) as $($cred.UserName), read-only."
            try {
                $json = Invoke-Command -VMName $T.vm -Credential $cred -ScriptBlock $audit -ArgumentList $opt
                if ($json -and $ls.text) {
                    Write-Host "Locksmith cross-check inside $($T.vm) (Mode 2, read-only)."
                    try { $lsJson = Invoke-Command -VMName $T.vm -Credential $cred -ScriptBlock $locksmithRun -ArgumentList $ls.text }
                    catch { $ls.reason = "Locksmith failed: $($_.Exception.Message)" }
                }
            } finally { $cred = $null; $secret = $null }
        }
    } catch { $problems += "AD CS audit ($($T.id)): $($_.Exception.Message)" }

    $envelope = New-C360Envelope -Collector 'adcsaudit' -Errors $problems
    if ($T.id) { $envelope.scope = $T.id }
    if ($json) {
        $adcs = ($json | Out-String) | ConvertFrom-Json -AsHashtable
        $envelope.errors = @($envelope.errors + @($adcs['errors']) | Where-Object { $_ })
        $adcs.Remove('errors')
        $adcs.locksmith = $(if ($lsJson) { ($lsJson | Out-String) | ConvertFrom-Json -AsHashtable } else { [ordered]@{ ran = $false; reason = $ls.reason; issues = @() } })
        $adcs.locksmith.commit = $LocksmithCommit.Substring(0, 7)
        $adcs.target = [ordered]@{ id = $T.id; name = $T.name; owner = $T.owner; connect = $T.connect; vm = $T.vm; server = $T.server }
        $envelope.adcs = $adcs
    }
    $file = Write-C360Envelope -Envelope $envelope -Inbox $Inbox -Suffix $T.id
    $forest = $null
    if ($envelope.Contains('adcs')) {
        $a = $envelope.adcs; $forest = $a.forest.name
        if ($a.locksmith.ran) { Write-Host "Locksmith $($a.locksmith.version): $(@($a.locksmith.issues).Count) issue(s)." -ForegroundColor Green } elseif ($a.locksmith.reason) { Write-Host $a.locksmith.reason -ForegroundColor Yellow }
        Write-Host ("Read {0} templates, {1} CA(s) ({2}), {3} issued certificates, {4} CA certificates in forest {5}." -f @($a.templates).Count, @($a.cas).Count, ((@($a.cas) | ForEach-Object { "$($_.name)$(if ($_.local) { ' with registry, database and IIS' })" }) -join ', '), @($a.issued.rows).Count, @($a.pki).Count, $forest) -ForegroundColor Green
    }
    foreach ($p in $envelope.errors) { Write-Host "Problem: $p" -ForegroundColor Yellow }
    Write-Host "Wrote $file"
    @{ ok = $envelope.Contains('adcs'); forest = $forest; message = $(if ($problems) { $problems[0] } elseif ($envelope.errors.Count) { "$($envelope.errors.Count) partial problem(s): $($envelope.errors[0])" } else { 'ok' }) }
}

# ---- Pick what to audit ----
if ($NetChild) {
    $c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($NetChild)) | ConvertFrom-Json -AsHashtable
    $run = @(@{ id = [string]$c.id; name = [string]$c.name; owner = [string]$c.owner; connect = 'network'; server = [string]$c.server; domain = [string]$c.domain })
}
elseif ($Local) { $run = @(@{ id = ''; name = $env:COMPUTERNAME; connect = 'local'; owner = 'PKI team' }) }
elseif ($Server) {
    $sec = $(if ($Secret) { $Secret } elseif ($dotenv.C360_CA_READ_SECRET) { $dotenv.C360_CA_READ_SECRET } else { 'ca-read' })
    $run = @(@{ id = (Get-TargetId $Server); name = $Server; connect = 'network'; server = $Server; secret = $sec; owner = 'PKI team' })
}
elseif ($VMName) { $run = @(@{ id = (Get-TargetId $VMName); name = $VMName; connect = 'hyperv'; vm = $VMName; secret = $AdminSecret; user = $User; owner = 'PKI team' }) }
else {
    $list = Read-JsonFile $TargetsFile
    $all = @($list.targets | Where-Object { $_ -and $_.id })
    if (-not $all.Count) { throw "No AD CS targets: add one on the c360 page 'AD CS targets', or set C360_CA_VM in .env and run again." }
    $run = @($all | Where-Object { $_.enabled -ne $false -and (-not $Target -or $Target -contains $_.id) })
    if ($Scheduled) {
        $state = Read-JsonFile $StateFile; if (-not $state) { $state = @{} }
        $requests = Read-JsonFile $RequestsFile; if (-not $requests) { $requests = @{} }
        $daily = [datetimeoffset](Get-Date).Date.AddHours(4).AddMinutes(23); if ([datetimeoffset](Get-Date) -lt $daily) { $daily = $daily.AddDays(-1) }
        $run = @($run | Where-Object {
            $last = $state[$_.id]; $at = $(if ($last -and $last.lastRunAt) { [datetimeoffset]::Parse($last.lastRunAt) } else { $null })
            $asked = $(if ($requests[$_.id]) { [datetimeoffset]::Parse($requests[$_.id]) } elseif ($requests['all']) { [datetimeoffset]::Parse($requests['all']) } else { $null })
            -not $at -or $at -lt $daily -or ($asked -and $asked -gt $at)
        })
        if (-not $run.Count) { return }
    }
}

$ok = @()
foreach ($t in $run) {
    $r = Invoke-AdcsTarget -T $t
    $ok += $r.ok
    if ($t.id -and -not $Local -and -not $r.delegated) {
        $state = Read-JsonFile $StateFile; if (-not $state) { $state = @{} }
        $state[$t.id] = [ordered]@{ lastRunAt = [datetimeoffset]::UtcNow.ToString('o'); ok = $r.ok; forest = $r.forest; message = $r.message; ranOn = $env:COMPUTERNAME }
        Write-JsonFile $StateFile $state
    }
}
Write-Host 'Check: open the AD CS pages in c360 (they pick the files up within a minute).'
if ($ok -contains $false) { exit 1 }
