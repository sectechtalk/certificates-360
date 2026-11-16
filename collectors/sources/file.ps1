# Certificate files on disk. Reads public certificate files only (*.cer/*.crt/*.pem); never opens .pfx or key files.
param($Config)
$certs = @(); $errors = @()
foreach ($p in @($Config.paths)) {
    if (-not $p -or -not (Test-Path $p.path)) { $errors += "path not found: $($p.path)"; continue }
    $files = Get-ChildItem -LiteralPath $p.path -File -Filter ($p.filter ?? '*.cer') -Recurse:([bool]$p.recurse) -ErrorAction SilentlyContinue |
             Where-Object { $_.Extension -in '.cer', '.crt', '.pem' }
    foreach ($f in $files) {
        # keyHintMatch limits the hint to matching paths (a Posh-ACME folder also holds certificates for other keys).
        $hint = if ($p.keyHint -and (-not $p.keyHintMatch -or $f.FullName -match $p.keyHintMatch)) { $p.keyHint } else { $null }
        try { $certs += New-C360CertificateEntry -Certificate $f.FullName -Location "file:$($f.FullName)" -KeyHint $hint }
        catch { $errors += "$($f.FullName): $($_.Exception.Message)" }
    }
}
@{ collector = 'file'; certificates = $certs; keys = @(); errors = $errors }
