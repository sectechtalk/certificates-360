# Bridge from a lab inventory file (JSON rows with a Source column per CA/platform). Reads one JSON file; touches nothing in the lab.
param($Config)
$path = $Config.inventory ?? $(throw 'pkilab.inventory is not set in the c360 config')
if (-not (Test-Path $path)) { throw "no lab inventory at $path (run your lab inventory script first)" }
$when = (Get-Item $path).LastWriteTimeUtc.ToString('o')
$rows = @(Get-Content $path -Raw | ConvertFrom-Json)
$rows | Group-Object Source | ForEach-Object {
    @{
        collector = $_.Name; collectedAt = $when; keys = @(); errors = @()
        certificates = @($_.Group | ForEach-Object {
            $status = if ($_.Status -in 'Revoked', 'Archived') { $_.Status } else { $null }
            $alg = if ($_.KeyAlgorithm) { ("$($_.KeyAlgorithm) $($_.KeySize)").Trim() } else { $null }
            [ordered]@{
                location = $_.Location; status = $status
                parsed = [ordered]@{ sha1 = $_.Thumbprint; subject = $_.Subject; issuer = $_.Issuer; serial = $_.Serial
                    notBefore = $_.NotBefore; notAfter = $_.NotAfter; dnsNames = $_.DnsNames; isCA = [bool]$_.IsCA; keyAlgorithm = $alg }
            } })
    }
}
