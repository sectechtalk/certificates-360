#requires -Version 7.0
# Shared helpers for c360 collectors. A collector only gathers raw material (certificate DER, key facts) and writes
# one envelope (schema c360.envelope/1) to the inbox. All parsing and linking happens in the c360 server.
Set-StrictMode -Version Latest

function ConvertTo-C360X509 {
    <# X509Certificate2 from an X509Certificate2, DER bytes, base64 DER, PEM text, or a file path. #>
    param([Parameter(Mandatory)]$Certificate)
    if ($Certificate -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) { return $Certificate }
    if ($Certificate -is [byte[]]) { return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate) }
    $s = "$Certificate"
    if ($s -match '-----BEGIN CERTIFICATE-----') {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(([regex]::Match($s, '(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----')).Value)
    }
    # Base64 DER first: Test-Path on a long base64 string throws "path too long" on Linux.
    if ($s.Length -gt 200 -and $s -match '^[A-Za-z0-9+/=\s]+$') {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($s))
    }
    if (Test-Path -LiteralPath $s -PathType Leaf) { return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($s) }
    [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($s))
}

function New-C360CertificateEntry {
    <# One certificates[] entry. -KeyHint is "<store>|<key label>" when the source knows which key signed it. #>
    param([Parameter(Mandatory)]$Certificate, [string]$Location, [string]$Status, [string]$KeyHint)
    $c = ConvertTo-C360X509 $Certificate
    $e = [ordered]@{ der = [Convert]::ToBase64String($c.RawData); location = $Location }
    if ($Status) { $e.status = $Status }
    if ($KeyHint) { $e.keyHint = $KeyHint }
    $e
}

function Get-C360SpkiBase64 {
    <# SubjectPublicKeyInfo (base64 DER) of a certificate, or of a PEM public key ("BEGIN PUBLIC KEY"). #>
    param([Parameter(Mandatory)]$InputObject)
    if ($InputObject -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) { return [Convert]::ToBase64String($InputObject.PublicKey.ExportSubjectPublicKeyInfo()) }
    $m = [regex]::Match("$InputObject", '(?s)-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----')
    if ($m.Success) { return ($m.Groups[1].Value -replace '\s', '') }
    $null
}

function New-C360Envelope {
    param([Parameter(Mandatory)][string]$Collector, [object[]]$Certificates = @(), [object[]]$Keys = @(), [string[]]$Errors = @())
    [ordered]@{
        schema = 'c360.envelope/1'; collector = $Collector; host = $env:C360_HOST ?? $env:COMPUTERNAME ?? [Environment]::MachineName   # C360_HOST: the PC a container runs on
        collectedAt = (Get-Date).ToUniversalTime().ToString('o')
        certificates = @($Certificates | Where-Object { $_ }); keys = @($Keys | Where-Object { $_ }); errors = @($Errors | Where-Object { $_ })
    }
}

function Write-C360Envelope {
    <# Writes <collector>-<COMPUTER>[-<Suffix>].json into the inbox (replacing the previous run) via a temp file, so the server never reads half a file.
       -Suffix keeps several runs of one collector apart (the AD CS audit writes one file per CA VM). #>
    param([Parameter(Mandatory)]$Envelope, [Parameter(Mandatory)][string]$Inbox, [string]$Suffix)
    New-Item -ItemType Directory -Force -Path $Inbox | Out-Null
    $safe = ($Suffix -replace '[^A-Za-z0-9_.-]', '')
    $name = if ($safe) { '{0}-{1}-{2}.json' -f $Envelope.collector, $Envelope.host, $safe } else { '{0}-{1}.json' -f $Envelope.collector, $Envelope.host }
    $tmp = Join-Path $Inbox ".$name.tmp"
    $Envelope | ConvertTo-Json -Depth 12 -Compress | Set-Content -LiteralPath $tmp -Encoding utf8NoBOM
    Move-Item -LiteralPath $tmp -Destination (Join-Path $Inbox $name) -Force
    Join-Path $Inbox $name
}

Export-ModuleMember -Function ConvertTo-C360X509, New-C360CertificateEntry, Get-C360SpkiBase64, New-C360Envelope, Write-C360Envelope
