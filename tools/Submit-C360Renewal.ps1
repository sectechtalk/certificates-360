#requires -Version 7.0
<#
.SYNOPSIS
  Submits one c360 renewal CSR to an AD CS issuing CA. Run it yourself on the Docker host, in a normal PowerShell 7
  window: it issues a real certificate.
.DESCRIPTION
  Two ways, chosen automatically:
  - CA VM (default when C360_CA_VM / -VMName names a Hyper-V VM on this computer that runs the CA, and the vault
    C360_SECRET_VAULT holds the CA admin login C360_CA_ADMIN_SECRET): the CSR is copied into the CA VM over
    PowerShell Direct (the local Hyper-V channel; no network remoting, no WinRM) and certreq -submit runs there against
    the local CA as C360_CA_ADMIN_USER. The password is read from the vault and never shown or typed.
  - Network (-Method RunAs, or when there is no CA VM here, for example a Docker host outside the domain): certreq
    runs on this computer and submits to the CA over its RPC interface (certreq -submit -config "host\CA name"),
    authenticating as -User (C360_CA_ADMIN_USER). With that login in the vault (C360_CA_ADMIN_SECRET as a
    PSCredential, or a password with C360_CA_ADMIN_USER), certreq starts like runas /netonly without typing; otherwise
    runas asks you for the password. The CA chain is built on this computer (AIA download plus C360_CA_FILES_DIR).
  Defaults come from .env next to compose.yaml (parameters override them):
    C360_CA_VM            Hyper-V VM that runs the CA (empty = runas only)
    C360_CA_ADMIN_USER    CA admin account, for example CONTOSO\CAAdmin
    C360_CA_ADMIN_SECRET  vault secret holding that account's password (default ca-admin)
    C360_SECRET_VAULT     SecretManagement vault (default c360)
    C360_CA_TEMPLATES     templates to try, in order (default WebServer)
    C360_CA_FILES_DIR     optional folder of CA certificate files (*.crt) to add to the saved CA chain
    C360_CA_CONFIG        the CA as "host\CA name" for the network route (else LAB_PKI_IP + the CA name from the inventory)
    LAB_PKI_IP            CA host for -CaConfig when it is not given (the CA name comes from the inventory)
  Result: data\csr\renewals\<id>.cer next to the CSR. The renewal script waiting on the target computer then
  downloads and installs it by itself. Nothing else changes on this computer or the CA.
.EXAMPLE
  pwsh -File .\tools\Submit-C360Renewal.ps1 -Id 0123456789abcdef
  pwsh -File .\tools\Submit-C360Renewal.ps1 -Id 0123456789abcdef -Method RunAs -CaConfig "ca01.contoso.example\Contoso Issuing CA 01" -User CONTOSO\CAAdmin
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{16}$')][string]$Id,
    [ValidateSet('Auto', 'LabVM', 'RunAs')][string]$Method = 'Auto',
    [string]$VMName,      # default: C360_CA_VM
    [string]$Vault,       # default: C360_SECRET_VAULT, else c360
    [string]$CaConfig,
    [string]$User,        # default: C360_CA_ADMIN_USER
    [string]$Template,    # default: CA VM picks the first published of C360_CA_TEMPLATES (else WebServer); runas uses the first of them
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$C360 = 'http://localhost:3360',
    [int]$WaitSeconds = 180,
    [string]$LabCaDir     # default: C360_CA_FILES_DIR (optional CA certificate files for the saved chain)
)
$ErrorActionPreference = 'Stop'
$dotenv = @{}
$envPath = Join-Path $Repo '.env'
if (Test-Path $envPath) { foreach ($line in Get-Content $envPath) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
$VMName = $VMName ? $VMName : $dotenv.C360_CA_VM
$Vault = $Vault ? $Vault : ($dotenv.C360_SECRET_VAULT ? $dotenv.C360_SECRET_VAULT : 'c360')
$User = $User ? $User : $dotenv.C360_CA_ADMIN_USER
$AdminSecret = $dotenv.C360_CA_ADMIN_SECRET ? $dotenv.C360_CA_ADMIN_SECRET : 'ca-admin'
$Templates = @(($dotenv.C360_CA_TEMPLATES ? $dotenv.C360_CA_TEMPLATES : 'WebServer') -split '[,;]' | ForEach-Object Trim | Where-Object { $_ })
$LabCaDir = $LabCaDir ? $LabCaDir : $dotenv.C360_CA_FILES_DIR
$CaConfig = $CaConfig ? $CaConfig : $dotenv.C360_CA_CONFIG
. (Join-Path $PSScriptRoot 'C360.NetOnly.ps1')
$dir = Join-Path $Repo 'data\csr\renewals'
$csr = Join-Path $dir "$Id.csr"; $cer = Join-Path $dir "$Id.cer"; $log = Join-Path $dir "$Id.submit.log"; $cmd = Join-Path $dir "$Id.submit.cmd"
if (-not (Test-Path $csr)) { throw "No CSR for renewal $Id yet ($csr). The target computer sends it first." }
$chainPem = Join-Path $dir "$Id.chain.pem"   # the CA chain (issuing CA, root), so the target computer can trust and install it
if ((Test-Path $cer) -and (Test-Path $chainPem)) { Write-Host "Already issued: $cer (CA chain: $chainPem)" -ForegroundColor Green; return }
$chainOnly = Test-Path $cer   # issued earlier, before the chain was saved: fetch only the chain

# c360 needs sign-in; the tools on this Docker host send the key c360 wrote to data\csr\host-tools.key instead.
$hostKeyFile = Join-Path $Repo 'data\csr\host-tools.key'
$C360Headers = @{}
if (Test-Path $hostKeyFile) { $C360Headers['X-C360-Host-Key'] = (Get-Content -Raw $hostKeyFile).Trim() }
$req = Invoke-RestMethod "$C360/api/renewals" -Headers $C360Headers -TimeoutSec 30
$r = $req.renewals | Where-Object id -eq $Id
if (-not $r) { throw "c360 has no renewal $Id." }
Write-Host "Renewal $Id : $($r.renews.commonName) -> $($r.target)   key: $($r.csr.keyAlgorithm) (TPM)"

function Show-Issued {
    $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
    Write-Host ("`nIssued: {0}  expires {1:yyyy-MM-dd}  by {2}" -f $x.Subject, $x.NotAfter, $x.Issuer) -ForegroundColor Green
    Write-Host "The renewal script on $($r.target) installs it within a minute. Check: c360 Renewals page shows Installed."
}

if ($Method -ne 'RunAs') {
    $vm = if ($VMName) { try { Get-VM -Name $VMName -ErrorAction Stop } catch { $null } }   # needs Hyper-V Administrators or an elevated window
    $secret = if (Get-Command Get-Secret -ErrorAction SilentlyContinue) { Get-Secret -Vault $Vault -Name $AdminSecret -ErrorAction SilentlyContinue }
    if ($vm -and $secret -and $User) {
        Write-Host "CA: inside CA VM $VMName (PowerShell Direct)   CA login: $User from vault $Vault"
        $cred = [pscredential]::new($User, $secret)
        $s = New-PSSession -VMName $VMName -Credential $cred
        try {
            $dirIn = "C:\c360-renewal\$Id"
            Invoke-Command -Session $s { param($d) New-Item -ItemType Directory -Force $d | Out-Null; Remove-Item "$d\*" -Force -ErrorAction SilentlyContinue } -ArgumentList $dirIn
            if ($chainOnly) { Copy-Item -ToSession $s -Path $cer -Destination "$dirIn\issued.cer" } else { Copy-Item -ToSession $s -Path $csr -Destination "$dirIn\req.csr" }
            $res = Invoke-Command -Session $s {
                param($d, $tpl, $only, $prefer)
                $cfg = (certutil -getconfig 2>$null | Select-String '"(.+)"').Matches[0].Groups[1].Value
                # The issued certificate's CA chain, built on the CA VM (which trusts its own root): public certificates only.
                function Get-IssuerChain($f) {
                    if (-not (Test-Path $f)) { return [pscustomobject]@{ Ders = @(); Status = 'no issued certificate' } }
                    $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($f)
                    $ch = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
                    $ch.ChainPolicy.RevocationMode = 'NoCheck'
                    $null = $ch.Build($x)
                    [pscustomobject]@{ Ders = @($ch.ChainElements | Select-Object -Skip 1 | ForEach-Object { [Convert]::ToBase64String($_.Certificate.RawData) })
                        Status = (@($ch.ChainStatus | ForEach-Object { "$($_.Status): $("$($_.StatusInformation)".Trim())" }) -join '; ') }
                }
                if ($only) { $c = Get-IssuerChain "$d\issued.cer"; return [pscustomobject]@{ Config = $cfg; Template = $null; Out = ''; Ok = $false; Chain = $c.Ders; ChainStatus = $c.Status } }
                # Published templates on this CA (certutil -CATemplates prints "Name: Display name -- Auto-Enroll").
                $published = @(certutil -CATemplates 2>$null | ForEach-Object { if ($_ -match '^\s*([^:\s]+):') { $Matches[1] } })
                if (-not $tpl) { $tpl = @($prefer + 'WebServer') | Where-Object { $published -contains $_ } | Select-Object -First 1 }
                if (-not $tpl) { return [pscustomobject]@{ Config = $cfg; Template = $null; Out = "No web server template published on this CA. Published: $($published -join ', '). Pass -Template <name>."; Ok = $false } }
                $o = certreq -q -config $cfg -attrib "CertificateTemplate:$tpl" -submit "$d\req.csr" "$d\issued.cer" 2>&1 | Out-String
                $c = Get-IssuerChain "$d\issued.cer"
                [pscustomobject]@{ Config = $cfg; Template = $tpl; Out = $o; Ok = (Test-Path "$d\issued.cer"); Chain = $c.Ders; ChainStatus = $c.Status }
            } -ArgumentList $dirIn, $Template, $chainOnly, $Templates
            if ($res.Ok) { Copy-Item -FromSession $s -Path "$dirIn\issued.cer" -Destination $cer -Force }
            $ders = @($res.Chain)
            if (Test-Path $cer) {
                if ($res.ChainStatus) { Write-Host "        chain on ${VMName}: $($res.ChainStatus)" -ForegroundColor Yellow }
                # Also CA certificate files saved on this computer (C360_CA_FILES_DIR\*.crt), if set;
                # c360 keeps only the ones that really sign this certificate's chain.
                $ders = @($ders + @(if ($LabCaDir) { Get-ChildItem -LiteralPath $LabCaDir -Filter *.crt -ErrorAction SilentlyContinue | ForEach-Object {
                    try { [Convert]::ToBase64String([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($_.FullName).RawData) } catch { } } }) |
                    Where-Object { $_ } | Select-Object -Unique)
            }
            if ($ders.Count) {
                ($ders | ForEach-Object { "-----BEGIN CERTIFICATE-----`n$(($_ -split '(.{64})' | Where-Object { $_ }) -join "`n")`n-----END CERTIFICATE-----`n" }) -join '' |
                    Set-Content -LiteralPath $chainPem -Encoding ascii -NoNewline
                $ders | ForEach-Object { Write-Host "        CA chain: $([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($_)).Subject)" }
            }
            Invoke-Command -Session $s { param($d) Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue } -ArgumentList $dirIn
        } finally { Remove-PSSession $s; $cred = $null; $secret = $null }
        if ($chainOnly) {
            if (-not (Test-Path $chainPem)) { throw "Could not get the CA chain: on $VMName '$($res.ChainStatus)', and no CA certificate files in '$LabCaDir'." }
            Write-Host "`nSaved the CA chain for renewal $Id. On $($r.target), run the renewal command again; add -TrustLabCA if it lists CAs this computer does not trust." -ForegroundColor Green
            return
        }
        Write-Host "        CA $($res.Config), template $($res.Template)"
        Set-Content -LiteralPath $log -Value "$($res.Config) template $($res.Template)`n$($res.Out)" -Encoding utf8
        if (Test-Path $cer) { Show-Issued; return }
        if ($res.Out -match 'RequestId:\s*(\d+)' -and $res.Out -match 'pending|Taken Under Submission') {
            Write-Host "`nThe CA ($($res.Config)) put request $($Matches[1]) under review. Approve it on $VMName, then run this command again." -ForegroundColor Yellow; return
        }
        Write-Host "`ncertreq on $VMName did not return a certificate. Its output:" -ForegroundColor Red
        Write-Host $res.Out
        throw "Submit failed (see above). A different template: add -Template <name>, or set C360_CA_TEMPLATES in .env."
    }
    if ($Method -eq 'LabVM') { throw "CA VM route not available: VM '$VMName' $(if ($vm) { 'found' } else { 'not found (set C360_CA_VM)' }), vault '$Vault' secret '$AdminSecret' $(if ($secret) { 'found' } else { 'not found' }), CA admin user $(if ($User) { $User } else { 'not set (C360_CA_ADMIN_USER)' })." }
    Write-Host "CA VM route not available (VM $(if (-not $VMName) { 'not set (C360_CA_VM)' } elseif ($vm) { "'$VMName' found" } else { "'$VMName' not visible: if it runs here, use an elevated PowerShell 7 window" })). Submitting over the network." -ForegroundColor Yellow
}

# The issued certificate's CA chain, built on this computer: certificates from C360_CA_FILES_DIR plus what the
# certificates' AIA addresses point to. Public certificates only. Writes $chainPem; returns the chain status text.
function Save-LocalChain {
    $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
    $ch = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    $ch.ChainPolicy.RevocationMode = 'NoCheck'
    $ch.ChainPolicy.DisableCertificateDownloads = $false
    if ($LabCaDir) { Get-ChildItem -LiteralPath $LabCaDir -Filter *.crt -ErrorAction SilentlyContinue | ForEach-Object { try { [void]$ch.ChainPolicy.ExtraStore.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($_.FullName)) } catch { } } }
    $null = $ch.Build($x)
    $ders = @($ch.ChainElements | Select-Object -Skip 1 | ForEach-Object { [Convert]::ToBase64String($_.Certificate.RawData) })
    if ($ders.Count) {
        ($ders | ForEach-Object { "-----BEGIN CERTIFICATE-----`n$(($_ -split '(.{64})' | Where-Object { $_ }) -join "`n")`n-----END CERTIFICATE-----`n" }) -join '' |
            Set-Content -LiteralPath $chainPem -Encoding ascii -NoNewline
        $ders | ForEach-Object { Write-Host "        CA chain: $([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($_)).Subject)" }
    }
    (@($ch.ChainStatus | ForEach-Object { "$($_.Status): $("$($_.StatusInformation)".Trim())" }) -join '; ')
}
if ($chainOnly) {
    $st = Save-LocalChain
    if (-not (Test-Path $chainPem)) { throw "Could not build the CA chain on this computer ($st). Put the CA certificate files (*.crt) in a folder and set C360_CA_FILES_DIR in .env, then run again." }
    Write-Host "`nSaved the CA chain for renewal $Id. On $($r.target), run the renewal command again; add -TrustLabCA if it lists CAs this computer does not trust." -ForegroundColor Green
    return
}

if (-not $CaConfig) {
    $inv = Invoke-RestMethod "$C360/api/inventory" -Headers $C360Headers -TimeoutSec 60
    $name = $inv.certificates | Where-Object { $_.sources -contains 'adcs' -and -not $_.isCA -and $_.issuerCommonName } |
        Group-Object issuerCommonName | Sort-Object Count -Descending | Select-Object -First 1 -ExpandProperty Name
    if (-not $name) { throw 'c360 knows no AD CS certificates, so the CA name is unknown. Pass -CaConfig "host\CA name".' }
    $hostName = $null
    $envFile = Join-Path $Repo '.env'
    if (Test-Path $envFile) { $m = Select-String -Path $envFile -Pattern '^\s*LAB_PKI_IP\s*=\s*([^#\s]+)' | Select-Object -First 1; if ($m) { $hostName = $m.Matches[0].Groups[1].Value.Trim('"') } }
    if (-not $hostName) { throw 'LAB_PKI_IP is not set in .env. Pass -CaConfig "host\CA name".' }
    $CaConfig = "$hostName\$name"
}
if (-not $Template) { $Template = $Templates[0] }
if (-not $User) { throw 'No CA admin account: pass -User DOMAIN\name or set C360_CA_ADMIN_USER in .env.' }
if ($CaConfig -notmatch '^[^\\"]+\\[^\\"]+$') { throw '-CaConfig must look like "host\CA name".' }
$login = $null
$vaultSecret = if (Get-Command Get-Secret -ErrorAction SilentlyContinue) { Get-Secret -Vault $Vault -Name $AdminSecret -ErrorAction SilentlyContinue }
if ($vaultSecret -is [pscredential]) { $login = $vaultSecret; $User = $login.UserName } elseif ($vaultSecret) { $login = [pscredential]::new($User, $vaultSecret) }
$vaultSecret = $null
Write-Host "CA: $CaConfig   template: $Template   CA login: $User ($(if ($login) { "from vault $Vault" } else { 'runas /netonly, typed' }))"

@"
@echo off
certreq.exe -submit -q -config "$CaConfig" -attrib "CertificateTemplate:$Template" "$csr" "$cer" > "$log" 2>&1
echo EXIT=%ERRORLEVEL%>> "$log"
"@ | Set-Content -LiteralPath $cmd -Encoding ascii
Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
if ($login) {
    try { $code = Invoke-C360NetOnly -Credential $login -FilePath "$env:windir\System32\cmd.exe" -ArgumentList @('/c', $cmd) -WorkingDirectory $dir -TimeoutMinutes ([math]::Ceiling($WaitSeconds / 60)) }
    finally { $login = $null }
    if ($code -eq -1) { Write-Host "certreq ran past $WaitSeconds seconds and was stopped." -ForegroundColor Yellow }
} else {
    Write-Host "`nrunas asks for the password of $User (typed here, not stored):" -ForegroundColor Cyan
    & runas.exe /netonly /user:$User "cmd.exe /c `"$cmd`""
    if ($LASTEXITCODE) { throw "runas failed (exit $LASTEXITCODE): wrong password or user name?" }
}

$deadline = (Get-Date).AddSeconds($WaitSeconds)
while (-not ((Test-Path $log) -and (Select-String -LiteralPath $log -Pattern '^EXIT=' -Quiet)) -and (Get-Date) -lt $deadline) { Start-Sleep 2 }
Remove-Item -LiteralPath $cmd -ErrorAction SilentlyContinue
$out = if (Test-Path $log) { Get-Content -LiteralPath $log -Raw } else { '' }
if (Test-Path $cer) {
    $st = Save-LocalChain
    if (-not (Test-Path $chainPem)) { Write-Host "        No CA chain saved ($st). Set C360_CA_FILES_DIR to a folder of CA certificate files (*.crt) and run this again to add it." -ForegroundColor Yellow }
    Show-Issued
} elseif ($out -match 'RequestId:\s*(\d+)' -and $out -match 'pending|Taken Under Submission') {
    Write-Host "`nThe CA put request $($Matches[1]) under review. Approve it on the CA, then on this PC: certreq -retrieve -config `"$CaConfig`" $($Matches[1]) `"$cer`"" -ForegroundColor Yellow
} else {
    Write-Host "`ncertreq did not return a certificate. Its output:" -ForegroundColor Red
    Write-Host $out
    throw 'Submit failed (see above).'
}
