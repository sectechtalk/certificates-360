# Certificate Transparency via Cert Spotter (free, no account needed for light use). Optional API key: SecretStore
# vault (ct.secretVault, default 'c360') secret 'certspotter-api-key' (read if present, never printed). pubkey_sha256 = SHA-256 of the SPKI,
# which is exactly how c360 links a public certificate to the HSM key that holds its private half.
param($Config)
$domains = @($Config.domains ?? @())
if (-not $domains) { throw 'ct.domains is empty in c360.config.json' }
$headers = @{ 'User-Agent' = 'c360-collector' }
try { $k = Get-Secret -Vault ($Config.secretVault ?? $env:C360_SECRET_VAULT ?? 'c360') -Name certspotter-api-key -AsPlainText -ErrorAction Stop; if ($k) { $headers.Authorization = "Bearer $k" } } catch { }
$certs = [System.Collections.Generic.List[object]]::new(); $errors = @()
foreach ($d in $domains) {
    $after = $null
    do {
        $q = "domain=$([uri]::EscapeDataString($d))&include_subdomains=$(([bool]($Config.includeSubdomains ?? $true)).ToString().ToLower())&expand=dns_names&expand=issuer&expand=cert_der"
        if ($after) { $q += "&after=$after" }
        # Invoke-RestMethod returns a JSON array as ONE object; pipe it through ForEach-Object to get one item per issuance.
        try { $page = @(Invoke-RestMethod -Uri "https://api.certspotter.com/v1/issuances?$q" -Headers $headers -TimeoutSec 60 | ForEach-Object { $_ }) }
        catch { $errors += "Cert Spotter $d : $($_.Exception.Message)"; break }
        foreach ($i in $page) {
            $loc = "ct:$d (Cert Spotter issuance $($i.id))"
            $status = if ($i.PSObject.Properties['revoked'] -and $i.revoked) { 'Revoked' } else { $null }
            if ($i.PSObject.Properties['cert_der'] -and $i.cert_der) {
                $e = New-C360CertificateEntry -Certificate $i.cert_der -Location $loc -Status $status
            } else {
                $e = [ordered]@{ location = $loc; status = $status; parsed = [ordered]@{
                    sha256 = $i.cert_sha256; spkiSha256 = $i.pubkey_sha256; dnsNames = @($i.dns_names); notBefore = $i.not_before; notAfter = $i.not_after
                    issuer = $i.issuer.name; issuerCommonName = $i.issuer.friendly_name } }
            }
            $certs.Add($e)
        }
        $after = if ($page.Count) { $page[-1].id } else { $null }
    } while ($page.Count -ge 100)
}
@{ collector = 'ct'; certificates = $certs; keys = @(); errors = $errors }
