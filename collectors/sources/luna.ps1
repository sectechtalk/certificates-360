# Thales Luna Cloud HSM (DPoD) partition, read-only, through Luna's cmu tool.
#  - key pairs: "<name>-priv" + "<name>-pub" objects = ONE key in c360, with the private key's HSM attributes
#  - certificate objects: exported (public data) and linked to their key pair by label
# Safety: the Crypto Officer password comes from SecretStore or a Docker secret (never typed, printed or logged). 10 wrong logins lock the
# CO, so the first CKR_PIN_INCORRECT stops this collector immediately with no retry.
param($Config)
# Runs on Windows (cmu.exe, password from SecretStore) or in the c360 Linux container (cmu, password from the Docker
# secret file named by C360_LUNA_PIN_FILE). The container sets C360_LUNA_CLIENT to its Linux client folder.
$clientDir = $env:C360_LUNA_CLIENT ?? $Config.clientDir ?? $(throw 'luna.clientDir is not set in the c360 config')
$slot = [int]($env:C360_LUNA_SLOT ?? $Config.slot ?? 3)
$partition = $Config.partition ?? $(throw 'luna.partition is not set in the c360 config')
$store = "luna:$partition"
$cmuExe = @((Join-Path $clientDir 'cmu.exe'), (Join-Path $clientDir 'bin/64/cmu'), (Join-Path $clientDir 'bin/cmu'), (Join-Path $clientDir 'cmu')) |
    Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
if (-not $cmuExe) { throw "cmu not found in $clientDir" }
$pin = if ($env:C360_LUNA_PIN_FILE) {
    if (-not (Test-Path $env:C360_LUNA_PIN_FILE)) { throw "Luna password file $($env:C360_LUNA_PIN_FILE) not found (Docker secret luna_co_pin)" }
    (Get-Content -LiteralPath $env:C360_LUNA_PIN_FILE -Raw).TrimEnd("`r", "`n")
} else {
    Get-Secret -Vault ($Config.secretVault ?? $env:C360_SECRET_VAULT ?? 'c360') -Name ($Config.secretName ?? 'luna-co-pin') -AsPlainText -ErrorAction Stop
}
if (-not $pin) { throw 'Luna CO password is empty or missing' }
$env:ChrystokiConfigurationPath = $clientDir
$tmp = Join-Path ([IO.Path]::GetTempPath()) "c360-luna-$([guid]::NewGuid().ToString('n'))"
New-Item -ItemType Directory -Path $tmp | Out-Null

function Cmu {
    $o = & $cmuExe @args -slot $slot -password $pin 2>&1 | Out-String
    if ($o -match 'CKR_PIN_INCORRECT') { throw 'STOP: Luna rejected the stored CO password (CKR_PIN_INCORRECT). Not retrying. Check luna-co-pin before running again.' }
    if ($o -match 'Error|failed|CKR_|Unknown option' -and $o -notmatch 'No Error') { throw "cmu $($args[0]) failed: $(($o -split "`n" | Select-String 'Error|CKR_|Unknown' | Select-Object -First 2) -join ' ')" }
    $o
}

Push-Location $clientDir
try {
    $objects = @([regex]::Matches((Cmu list), 'ouid=([0-9a-fA-F]+)\s+label=(\S+)') | ForEach-Object { [pscustomobject]@{ Ouid = $_.Groups[1].Value; Label = $_.Groups[2].Value } })
    $pairs = @{}
    foreach ($o in $objects) {
        if ($o.Label -match '^(.+)-(priv|pub)$') {
            if (-not $pairs[$Matches[1]]) { $pairs[$Matches[1]] = @{} }
            $pairs[$Matches[1]][$Matches[2]] = $o.Ouid
        }
    }
    $errors = @()
    $keys = foreach ($name in ($pairs.Keys | Sort-Object)) {
        $p = $pairs[$name]; $attrs = [ordered]@{}; $extractable = $null; $alg = $null
        if ($p.priv) {
            try {
                $raw = Cmu getattribute -ouid $p.priv -attributes 'extractable,neverextractable,sensitive,alwayssensitive,local,keytype'
                foreach ($line in ($raw -split "`n")) {
                    if ($line -match '^\s*(?:CKA_)?(\w+)\s*=\s*(\S+)') { $attrs[$Matches[1].ToLower()] = $Matches[2] }
                }
                $ex = $attrs.Keys | Where-Object { $_ -eq 'extractable' } | Select-Object -First 1
                if ($ex) { $extractable = $attrs[$ex] -match '^(1|true|yes|0x0*1)$' }
                $kt = $attrs[($attrs.Keys | Where-Object { $_ -match '^key_?type$' } | Select-Object -First 1) ?? 'keytype']
                # cmu on DPoD prints text (RSA, ECDSA); other versions print the PKCS#11 number or CKK_ name.
                $alg = if ($kt -match '^(0|0x0+|CKK_RSA|RSA)$') { 'RSA' } elseif ($kt -match '^(3|0x0*3|CKK_EC\w*|ECDSA|EC)$') { 'EC' } else { $kt }
            } catch { if ($_.Exception.Message -like 'STOP:*') { throw }; $errors += "attributes for ${name}: $($_.Exception.Message)" }
        }
        [ordered]@{ label = $name; store = $store; protection = 'hsm'; algorithm = $alg; extractable = $extractable
                    attributes = $attrs; objects = [ordered]@{ private = $p.priv; public = $p.pub }; location = "$store (slot $slot)" }
    }
    $pairNames = @($pairs.Keys | Sort-Object Length -Descending)
    $certs = foreach ($o in ($objects | Where-Object { $_.Label -notmatch '-(priv|pub)$' })) {
        $out = Join-Path $tmp "$($o.Ouid).cer"
        try {
            Cmu export -ouid $o.Ouid -outputfile $out | Out-Null
            $hint = $pairNames | Where-Object { $o.Label.StartsWith("$_-") } | Select-Object -First 1
            New-C360CertificateEntry -Certificate ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($out)) `
                -Location "$store object $($o.Label)" -KeyHint ($hint ? "$store|$hint" : $null)
        } catch { if ($_.Exception.Message -like 'STOP:*') { throw }; $errors += "export $($o.Label): $($_.Exception.Message)" }
    }
    @{ collector = 'luna'; certificates = @($certs); keys = @($keys); errors = $errors }
} finally {
    Pop-Location; $pin = $null
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
