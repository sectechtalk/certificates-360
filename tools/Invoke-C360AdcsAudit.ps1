#requires -Version 7.0
<#
.SYNOPSIS
  AD CS hardening audit for c360: reads certificate templates, enrollment rights, PKI objects and the CA's relay
  settings, and writes them to the c360 inbox for the AD CS hardening page. Read-only.
.DESCRIPTION
  Runs on the Docker host, which runs the issuing CA as a Hyper-V VM (C360_CA_VM in .env). It opens a PowerShell
  Direct session into the CA VM (the local Hyper-V channel; no network remoting, no WinRM) with the CA admin login
  from the vault (C360_CA_ADMIN_USER, password in vault secret C360_CA_ADMIN_SECRET: the same login
  Submit-C360Renewal.ps1 uses; never shown or typed), and inside the CA it only READS:
    Active Directory (LDAP, configuration partition)
      - every certificate template: flags, EKUs, issuance policies, owner and permissions
      - every enrollment service (CA) and the templates it publishes, with its owner and permissions
      - owner and permissions of the PKI containers (Public Key Services, Certificate Templates, NTAuthCertificates ...)
      - issuance policies linked to a group (msDS-OIDToGroupLink)
    The CA's registry: EditFlags, InterfaceFlags, DisableExtensionList and the CA permissions; NTLM settings
      (RestrictReceivingNTLMTraffic, LmCompatibilityLevel)
    IIS (appcmd list only): web enrollment and enrollment web service applications, their bindings, Require SSL,
      Extended Protection and authentication providers
  Result: data\inbox\adcsaudit-<COMPUTER>.json. Nothing is changed in Active Directory, on the CA or in IIS.
  c360 turns it into findings (ESC1-ESC16) and the KB5005413 checklist (server/adcs.mjs).

  -Local   run the same reads on THIS computer instead (a domain-joined CA server; no VM), writing into -Inbox.
  -Install register the daily scheduled task "c360 AD CS audit" (04:23, as you, elevated: PowerShell Direct needs it).
  Needs: PowerShell 7 as administrator (or a member of Hyper-V Administrators) on the Docker host.
  Settings come from .env next to compose.yaml; parameters override them.
.EXAMPLE
  pwsh -File .\tools\Invoke-C360AdcsAudit.ps1
  pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -Install
#>
[CmdletBinding()]
param(
    [string]$VMName,      # default: C360_CA_VM
    [string]$Vault,       # default: C360_SECRET_VAULT, else c360
    [string]$User,        # default: C360_CA_ADMIN_USER
    [switch]$Local,
    [switch]$Install,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$Inbox,
    [string]$TaskName = 'c360 AD CS audit'
)
$ErrorActionPreference = 'Stop'
$dotenv = @{}
$envPath = Join-Path $Repo '.env'
if (Test-Path $envPath) { foreach ($line in Get-Content $envPath) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$VMName = $VMName ? $VMName : $dotenv.C360_CA_VM
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ? $dotenv.C360_SECRET_VAULT : 'c360')
$User = $User ? $User : $dotenv.C360_CA_ADMIN_USER
$AdminSecret = $dotenv.C360_CA_ADMIN_SECRET ? $dotenv.C360_CA_ADMIN_SECRET : 'ca-admin'
if (-not $Inbox) { $Inbox = $env:C360_INBOX ? $env:C360_INBOX : (Join-Path $Repo 'data\inbox') }
$isAdmin = $IsWindows -and ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Install) {
    if (-not $isAdmin) { throw 'Run -Install in PowerShell 7 opened with "Run as administrator": the task runs elevated so it can open the CA VM.' }
    $pwsh = (Get-Process -Id $PID).Path
    $arg = "-NoProfile -NonInteractive -WindowStyle Hidden -File `"$(Join-Path $Repo 'tools\Invoke-C360AdcsAudit.ps1')`" -Repo `"$Repo`""
    $action = New-ScheduledTaskAction -Execute $pwsh -Argument $arg -WorkingDirectory $Repo
    $trigger = New-ScheduledTaskTrigger -Daily -At '04:23'
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'c360: read-only AD CS hardening audit (templates, enrollment rights, CA relay settings) into the c360 inbox' -Force | Out-Null
    Write-Host "Scheduled task '$TaskName': daily 04:23 as $env:USERNAME (elevated), also catches up after the PC was off." -ForegroundColor Green
    Write-Host "Check: Get-ScheduledTaskInfo -TaskName '$TaskName'"
}

# ---- The audit: runs INSIDE the CA (PowerShell Direct, Windows PowerShell 5.1) or here with -Local. Reads only. ----
# Written for Windows PowerShell 5.1: no ?? or ternary operators. Returns one JSON string.
$audit = {
    $ErrorActionPreference = 'Stop'
    $errors = New-Object System.Collections.ArrayList
    $out = [ordered]@{ schema = 'c360.adcs/1'; collectedFrom = $env:COMPUTERNAME; forest = $null; templates = @(); cas = @(); containers = @(); oidGroupLinks = @() }
    $ADR = [System.DirectoryServices.ActiveDirectoryRights]
    function Get-SidName($sid) { try { (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { $null } }
    function Get-One($p, $n) { if ($p.Contains($n) -and $p[$n].Count) { $p[$n][0] } else { $null } }
    function Get-Many($p, $n) { if ($p.Contains($n)) { @($p[$n] | ForEach-Object { [string]$_ }) } else { @() } }
    try {
        $rootDse = [adsi]'LDAP://RootDSE'
        $config = [string]$rootDse.configurationNamingContext
        $schemaNc = [string]$rootDse.schemaNamingContext
    } catch { [void]$errors.Add("Active Directory not reachable from $($env:COMPUTERNAME): $($_.Exception.Message)"); $out.errors = @($errors); return ($out | ConvertTo-Json -Depth 10 -Compress) }
    $pks = "CN=Public Key Services,CN=Services,$config"
    try { $f = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest(); $out.forest = @{ name = $f.Name; domains = @($f.Domains | ForEach-Object { $_.Name }) } }
    catch { [void]$errors.Add("forest: $($_.Exception.Message)") }

    # Rights GUIDs are named from the forest's own Extended-Rights container and schema (nothing hard-coded).
    $guidNames = @{}
    function Get-GuidName([guid]$g) {
        if ($g -eq [guid]::Empty) { return '' }
        $k = $g.ToString()
        if ($guidNames.ContainsKey($k)) { return $guidNames[$k] }
        $n = $null
        try {
            $s = New-Object System.DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=Extended-Rights,$config", "(rightsGuid=$k)", [string[]]@('cn'))
            $r = $s.FindOne(); if ($r) { $n = [string]$r.Properties['cn'][0] }
            if (-not $n) {
                $hex = ($g.ToByteArray() | ForEach-Object { '\' + $_.ToString('x2') }) -join ''
                $s = New-Object System.DirectoryServices.DirectorySearcher([adsi]"LDAP://$schemaNc", "(schemaIDGUID=$hex)", [string[]]@('lDAPDisplayName'))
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
        foreach ($t in ([adsi]"LDAP://CN=Certificate Templates,$pks").Children) {
            try {
                $p = $t.Properties; $acl = Get-ObjectAcl $t
                $out.templates += @{ name = [string](Get-One $p 'cn'); displayName = [string](Get-One $p 'displayName'); schemaVersion = (Get-One $p 'msPKI-Template-Schema-Version')
                    nameFlag = (Get-One $p 'msPKI-Certificate-Name-Flag'); enrollmentFlag = (Get-One $p 'msPKI-Enrollment-Flag'); privateKeyFlag = (Get-One $p 'msPKI-Private-Key-Flag')
                    raSignature = (Get-One $p 'msPKI-RA-Signature'); ekus = @(Get-Many $p 'pKIExtendedKeyUsage'); appPolicies = @(Get-Many $p 'msPKI-Certificate-Application-Policy')
                    issuancePolicies = @(Get-Many $p 'msPKI-Certificate-Policy'); owner = $acl.owner; aces = $acl.aces }
            } catch { [void]$errors.Add("template $($t.Name): $($_.Exception.Message)") }
        }
    } catch { [void]$errors.Add("certificate templates: $($_.Exception.Message)") }

    # ---- This computer's CA (registry), matched to its enrollment service below ----
    $localCa = $null
    $cfgKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    if (Test-Path $cfgKey) {
        try {
            $activeCa = (Get-ItemProperty $cfgKey).Active
            $caKey = Join-Path $cfgKey $activeCa
            $ci = Get-ItemProperty $caKey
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
            $pmKey = Join-Path $caKey 'PolicyModules'
            $pm = Get-ItemProperty (Join-Path $pmKey ((Get-ItemProperty $pmKey).Active))
            $localCa = @{ name = [string]$activeCa; commonName = [string]$ci.CommonName; editFlags = $pm.EditFlags; interfaceFlags = $ci.InterfaceFlags
                disableExtensions = @($pm.DisableExtensionList | Where-Object { $_ }); security = $security }
        } catch { [void]$errors.Add("CA registry on $($env:COMPUTERNAME): $($_.Exception.Message)") }
        # IIS: web enrollment (/CertSrv) and enrollment web service (*_CES_*) applications. appcmd list only.
        $web = @{ installed = $false; apps = @() }
        $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
        if (Test-Path $appcmd) {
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
        $msv = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
        $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
        if ($localCa) { $localCa.web = $web; $localCa.ntlm = @{ restrictReceiving = $msv.RestrictReceivingNTLMTraffic; lmCompatibilityLevel = $lsa.LmCompatibilityLevel } }
    } else { [void]$errors.Add("$($env:COMPUTERNAME) is not a CA (no CertSvc configuration): only Active Directory was read") }

    # ---- Enrollment services (every CA in the forest) ----
    $fqdn = try { [System.Net.Dns]::GetHostEntry('').HostName } catch { $env:COMPUTERNAME }
    $matched = $false
    try {
        foreach ($e in ([adsi]"LDAP://CN=Enrollment Services,$pks").Children) {
            $p = $e.Properties; $acl = Get-ObjectAcl $e
            $name = [string](Get-One $p 'cn'); $dns = [string](Get-One $p 'dNSHostName')
            $ca = @{ name = $name; dnsHostName = $dns; domain = $(if ($dns -match '^[^.]+\.(.+)$') { $Matches[1] } else { $null }); published = @(Get-Many $p 'certificateTemplates')
                owner = $acl.owner; aces = $acl.aces; local = $false }
            if ($localCa -and ($name -ieq $localCa.name -or $name -ieq $localCa.commonName -or ($dns -and $dns -ieq $fqdn))) {
                $matched = $true; $ca.local = $true
                foreach ($k in 'editFlags', 'interfaceFlags', 'disableExtensions', 'security', 'web', 'ntlm') { $ca[$k] = $localCa[$k] }
            }
            $out.cas += $ca
        }
    } catch { [void]$errors.Add("enrollment services: $($_.Exception.Message)") }
    if ($localCa -and -not $matched) { [void]$errors.Add("the CA on $($env:COMPUTERNAME) ($($localCa.name)) has no enrollment service object in Active Directory") }

    # ---- PKI containers (ESC5) and issuance policies linked to groups (ESC13) ----
    foreach ($c in @(@('Public Key Services', $pks), @('Certificate Templates', "CN=Certificate Templates,$pks"), @('Enrollment Services', "CN=Enrollment Services,$pks"),
            @('Certification Authorities', "CN=Certification Authorities,$pks"), @('NTAuthCertificates', "CN=NTAuthCertificates,$pks"), @('AIA', "CN=AIA,$pks"), @('OID', "CN=OID,$pks"))) {
        try { $de = [adsi]"LDAP://$($c[1])"; [void]$de.Guid; $acl = Get-ObjectAcl $de; $out.containers += @{ name = $c[0]; owner = $acl.owner; aces = $acl.aces } }
        catch { [void]$errors.Add("container $($c[0]): $($_.Exception.Message)") }
    }
    try {
        $s = New-Object System.DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=OID,$pks", '(msDS-OIDToGroupLink=*)', [string[]]@('msPKI-Cert-Template-OID', 'displayName', 'msDS-OIDToGroupLink'))
        foreach ($r in $s.FindAll()) {
            $g = [string]$r.Properties['msds-oidtogrouplink'][0]
            $out.oidGroupLinks += @{ oid = [string]$r.Properties['mspki-cert-template-oid'][0]; name = [string]$r.Properties['displayname'][0]; group = $(if ($g -match '^CN=([^,]+)') { $Matches[1] } else { $g }) }
        }
    } catch { [void]$errors.Add("issuance policy links: $($_.Exception.Message)") }

    $out.errors = @($errors)
    $out | ConvertTo-Json -Depth 10 -Compress
}

# ---- Run it ----
Import-Module (Join-Path $Repo 'collectors\C360.Collector.psm1') -Force
$problems = @()
$json = $null
try {
    if ($Local) {
        Write-Host "AD CS audit on this computer ($env:COMPUTERNAME), read-only."
        $json = & $audit
    } else {
        if (-not $VMName) { throw 'No CA VM: set C360_CA_VM in .env (the Hyper-V VM that runs the issuing CA), or run with -Local on a CA server.' }
        if (-not $User) { throw 'No CA admin user: set C360_CA_ADMIN_USER in .env (same login Submit-C360Renewal.ps1 uses).' }
        $vm = try { Get-VM -Name $VMName -ErrorAction Stop } catch { $null }
        if (-not $vm) { throw "CA VM '$VMName' not visible: run in PowerShell 7 as administrator (or as a member of Hyper-V Administrators)." }
        if ($vm.State -ne 'Running') { throw "CA VM '$VMName' is $($vm.State). Start it, then run the audit again (the audit never starts or changes a VM)." }
        $secret = if (Get-Command Get-Secret -ErrorAction SilentlyContinue) { Get-Secret -Vault $Vault -Name $AdminSecret -ErrorAction SilentlyContinue }
        if (-not $secret) { throw "No CA admin password in vault '$Vault' secret '$AdminSecret' (C360_CA_ADMIN_SECRET)." }
        Write-Host "AD CS audit inside CA VM $VMName (PowerShell Direct) as $User, read-only."
        $cred = [pscredential]::new($User, $secret)
        try { $json = Invoke-Command -VMName $VMName -Credential $cred -ScriptBlock $audit } finally { $cred = $null; $secret = $null }
    }
} catch { $problems += "AD CS audit: $($_.Exception.Message)" }

$envelope = New-C360Envelope -Collector 'adcsaudit' -Errors $problems
if ($json) {
    $adcs = ($json | Out-String) | ConvertFrom-Json -AsHashtable
    $envelope.errors = @($envelope.errors + @($adcs['errors']) | Where-Object { $_ })
    $adcs.Remove('errors')
    $envelope.adcs = $adcs
}
$file = Write-C360Envelope -Envelope $envelope -Inbox $Inbox
if ($envelope.Contains('adcs')) {
    $a = $envelope.adcs
    Write-Host ("Read {0} templates, {1} CA(s) ({2}), {3} PKI containers in forest {4}." -f @($a.templates).Count, @($a.cas).Count, ((@($a.cas) | ForEach-Object { "$($_.name)$(if ($_.local) { ' with registry and IIS' })" }) -join ', '), @($a.containers).Count, $a.forest.name) -ForegroundColor Green
}
foreach ($p in $envelope.errors) { Write-Host "Problem: $p" -ForegroundColor Yellow }
Write-Host "Wrote $file"
Write-Host 'Check: open the AD CS hardening page in c360 (it picks the file up within a minute).'
if (-not $envelope.Contains('adcs')) { exit 1 }
