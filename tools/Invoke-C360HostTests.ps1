#requires -Version 7.0
<#
.SYNOPSIS
  c360 host test runner (the Windows Docker host). Answers test requests the c360 container drops in data\tests\requests:
  certutil -verify -urlfetch, a .NET chain build in machine context with online revocation, and where each chain
  certificate sits in this computer's stores (Root, AuthRoot, CA, Disallowed). Writes data\tests\results\<id>.json.
.DESCRIPTION
  Read-only: it never imports, trusts or deletes a certificate. Runs every 2 minutes as a scheduled task
  ("c360 host tests", registered by scripts\Initialize-C360Host.ps1 -Apply). No listener, no remoting.
.EXAMPLE
  pwsh -NoProfile -File .\tools\Invoke-C360HostTests.ps1        # process whatever is queued, once
#>
[CmdletBinding()]
param([string]$Dir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'data\tests'))
$ErrorActionPreference = 'Stop'
$reqDir = Join-Path $Dir 'requests'; $resDir = Join-Path $Dir 'results'
New-Item -ItemType Directory -Force $reqDir, $resDir | Out-Null
Set-Content -LiteralPath (Join-Path $resDir '.heartbeat') -Value (Get-Date).ToUniversalTime().ToString('o')

function Check($name, $status, $detail) { [ordered]@{ name = $name; status = $status; detail = $detail } }
$stores = 'LocalMachine\Root', 'LocalMachine\AuthRoot', 'LocalMachine\CA', 'LocalMachine\Disallowed', 'LocalMachine\My', 'CurrentUser\Root', 'CurrentUser\CA'

foreach ($f in Get-ChildItem $reqDir -Filter '*.json' -File) {
    $req = Get-Content -Raw -LiteralPath $f.FullName | ConvertFrom-Json
    $checks = [System.Collections.Generic.List[object]]::new()
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "c360-$($req.id)"
    New-Item -ItemType Directory -Force $tmp | Out-Null
    $certutil = ''
    try {
        $leafFile = Join-Path $tmp 'leaf.pem'
        Set-Content -LiteralPath $leafFile -Value $req.chain[0].pem -NoNewline
        $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new($leafFile)

        # 1. certutil -verify -urlfetch: chain + every CDP / AIA / OCSP fetch, as Windows itself does it.
        $certutil = (& certutil -verify -urlfetch $leafFile 2>&1 | Out-String)
        $ok = $certutil -match 'Leaf certificate revocation check passed|CertUtil: -verify command completed successfully'
        $errs = @($certutil -split "`r?`n" | Where-Object { $_ -match 'ERROR|CRYPT_E_|CERT_E_|0x8009|0x800b|Expired|Untrusted|revoked' } | ForEach-Object Trim | Select-Object -Unique -First 6)
        $checks.Add((Check 'certutil -verify -urlfetch' ($(if ($ok -and -not $errs) { 'pass' } elseif ($ok) { 'warn' } else { 'fail' })) ($(if ($errs) { $errs -join ' | ' } else { 'chain built, revocation checked, no errors' }))))

        # 2. .NET chain in machine context, online revocation for the whole chain.
        $ch = [Security.Cryptography.X509Certificates.X509Chain]::new($true)
        $ch.ChainPolicy.RevocationMode = 'Online'; $ch.ChainPolicy.RevocationFlag = 'EntireChain'
        $ch.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(15)
        $built = $ch.Build($leaf)
        $status = @($ch.ChainStatus | ForEach-Object { "$($_.Status): $($_.StatusInformation.Trim())" })
        $path = @($ch.ChainElements | ForEach-Object { $_.Certificate.GetNameInfo('SimpleName', $false) }) -join '  ->  '
        $checks.Add((Check 'Chain (.NET, machine context, online revocation)' ($(if ($built) { 'pass' } else { 'fail' })) ("$path$(if ($status) { '; ' + ($status -join '; ') } else { '; trusted, no problems' })")))

        # 3. Where each chain certificate lives in this computer's stores (root must be in Root/AuthRoot to be trusted).
        $chainCerts = @($ch.ChainElements | ForEach-Object Certificate)
        foreach ($c in $chainCerts) {
            $where = @(foreach ($s in $stores) { if (Test-Path "Cert:\$s\$($c.Thumbprint)") { $s } })
            $isRoot = $c.Subject -eq $c.Issuer
            $trusted = $where | Where-Object { $_ -match '\\(Root|AuthRoot)$' }
            $bad = $where | Where-Object { $_ -match 'Disallowed' }
            $st = if ($bad) { 'fail' } elseif ($isRoot -and -not $trusted) { 'fail' } elseif ($isRoot -or $where) { 'pass' } else { 'info' }
            $role = if ($isRoot) { 'Root' } elseif ($c.Thumbprint -eq $leaf.Thumbprint) { 'Certificate' } else { 'Intermediate' }
            $detail = if ($where) { "found in $($where -join ', ')" } elseif ($role -eq 'Intermediate') { 'not in any store (Windows fetched it by AIA or from cache; fine as long as AIA stays reachable)' } elseif ($isRoot) { 'NOT in Root or AuthRoot: this computer does not trust it' } else { 'not installed on this computer' }
            if ($bad) { $detail += ' (DISALLOWED: explicitly distrusted)' }
            $checks.Add((Check "$role in stores: $($c.GetNameInfo('SimpleName', $false)) [$($c.Thumbprint)]" $st $detail))
        }
        if (-not ($chainCerts | Where-Object { $_.Subject -eq $_.Issuer })) {
            $checks.Add((Check 'Root' 'fail' 'Windows could not reach a root for this certificate: AIA unreachable or the root is missing from the stores'))
        }
    } catch {
        $checks.Add((Check 'Host runner' 'fail' $_.Exception.Message))
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
    $result = [ordered]@{ id = $req.id; ranOn = $env:COMPUTERNAME; ranAs = $env:USERNAME; ranAt = (Get-Date).ToUniversalTime().ToString('o')
        checks = $checks; certutil = $(if ($certutil.Length -gt 20000) { $certutil.Substring(0, 20000) + "`n... (cut)" } else { $certutil }) }
    $out = Join-Path $resDir "$($req.id).json"
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$out.tmp" -Encoding utf8NoBOM
    Move-Item -Force "$out.tmp" $out
    Remove-Item -LiteralPath $f.FullName -Force
}
# Results older than a day are not needed.
Get-ChildItem $resDir -Filter '*.json' -File | Where-Object LastWriteTime -lt (Get-Date).AddDays(-1) | Remove-Item -Force -ErrorAction SilentlyContinue
