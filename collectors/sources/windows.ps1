# Windows certificate stores on this computer. For each certificate with a private key, reports where the key lives:
# TPM (Microsoft Platform Crypto Provider = c360's "mock HSM"), smart card, or software, and whether it can be exported.
# Reads only; never exports a private key. LocalMachine keys need an elevated shell to inspect (else protection=unknown).
param($Config)
$stores = @($Config.stores ?? @('Cert:\LocalMachine\My', 'Cert:\CurrentUser\My'))
$computer = $env:COMPUTERNAME ?? [Environment]::MachineName
$certs = @(); $keys = @(); $errors = @()

function Get-KeyFacts($c) {
    $k = $null
    try { $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c) } catch { }
    if (-not $k) { try { $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($c) } catch { } }
    if (-not $k) { return @{ provider = $null; name = $null; exportable = $null } }
    try {
        if ($k.PSObject.Properties['Key'] -and $k.Key -is [System.Security.Cryptography.CngKey]) {
            $policy = $k.Key.ExportPolicy
            return @{ provider = $k.Key.Provider.Provider; name = $k.Key.KeyName
                      exportable = [bool]($policy -band ([System.Security.Cryptography.CngExportPolicies]::AllowExport -bor [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport)) }
        }
        if ($k.PSObject.Properties['CspKeyContainerInfo']) {
            $i = $k.CspKeyContainerInfo
            return @{ provider = $i.ProviderName; name = $i.KeyContainerName; exportable = $i.Exportable }
        }
    } finally { $k.Dispose() }
    @{ provider = $null; name = $null; exportable = $null }
}

foreach ($s in $stores) {
    if (-not (Test-Path $s)) { $errors += "store not found: $s"; continue }
    foreach ($c in (Get-ChildItem $s | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509Certificate2] })) {
        $loc = "${computer}:$s\$($c.Thumbprint)"
        $certs += New-C360CertificateEntry -Certificate $c -Location $loc
        if (-not $c.HasPrivateKey) { continue }
        $f = Get-KeyFacts $c
        $protection = switch -Regex ($f.provider) {
            'Platform Crypto Provider' { 'tpm' } 'Smart Card' { 'smartcard' } '^$' { 'unknown' } default { 'software' } }
        $keys += [ordered]@{ label = ($f.name ?? "key of $($c.Thumbprint)"); store = "windows:${computer}:$s"; protection = $protection
                             extractable = $f.exportable; spki = (Get-C360SpkiBase64 $c); location = $loc
                             attributes = [ordered]@{ provider = $f.provider } }
    }
}
@{ collector = 'windows'; certificates = $certs; keys = $keys; errors = $errors }
