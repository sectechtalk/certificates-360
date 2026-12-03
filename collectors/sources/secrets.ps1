# Secrets on THIS computer, by NAME and LOCATION only, so each one can be found and rotated. Never reads a value:
#  1. Every PowerShell SecretManagement vault registered for this user (SecretStore and any other extension vault):
#     Get-SecretInfo only (name, type, vault, metadata key names; dates when the metadata holds them).
#     Get-Secret is never called.
#  2. Secret files: file name, full path and dates (Get-Item). The file is never opened.
#     - the Docker secret files c360 writes from the vault (C360_LUNA_PIN_FILE, C360_F360_SECRET_FILE in .env)
#     - the Thales DPoD client config in C360_LUNA_CLIENT_DIR (Chrystoki.conf / crystoki.ini hold the client secret)
#     - the ACME account key and certificate keys in C360_POSH_ACME_DIR (acct.json, *.key, *.pfx)
#     - every file under the paths in C360_SECRET_FILES (.env, ';'-separated) and in secrets.files of the config
# Runs on the Docker host (scheduled task "c360 windows collector"): a container can't see the user's vaults.
#
# Config (secrets in the collector config, all optional):
#   "secrets": { "files": [ { "path": "C:\\keys", "filter": "*", "recurse": true, "note": "API keys" } ] }
param($Config)
$computer = $env:COMPUTERNAME ?? [Environment]::MachineName
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$items = [System.Collections.Generic.List[object]]::new(); $errors = @()
$iso = { param($d) if ($d) { ([datetime]$d).ToUniversalTime().ToString('o') } }

# .env next to compose.yaml: KEY=value lines; a trailing "# comment" is ignored (same parser as Initialize-C360Host.ps1).
$dotenv = @{}
$envFile = Join-Path $repo '.env'
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } }
}
$setting = { param($k, $default) $v = [Environment]::GetEnvironmentVariable($k); if ($v) { $v } elseif ($dotenv[$k]) { $dotenv[$k] } else { $default } }
$resolve = { param($p) if (-not $p) { return $null }; if ([IO.Path]::IsPathRooted($p)) { [IO.Path]::GetFullPath($p) } else { [IO.Path]::GetFullPath((Join-Path $repo $p)) } }
$c360Vault = & $setting 'C360_SECRET_VAULT' 'c360'

# ---- 1. SecretManagement vaults ----
if (-not (Get-Command Get-SecretVault -ErrorAction SilentlyContinue)) {
    $errors += 'Microsoft.PowerShell.SecretManagement is not installed on this computer: no vaults read'
} else {
    foreach ($v in @(Get-SecretVault -ErrorAction SilentlyContinue)) {
        # A SecretStore that needs a password throws here when run non-interactively (the scheduled task): reported.
        try { $infos = @(Get-SecretInfo -Vault $v.Name -ErrorAction Stop) }
        catch { $errors += "vault '$($v.Name)': $($_.Exception.Message)"; continue }
        foreach ($i in $infos) {
            $md = @{}; if ($i.Metadata) { foreach ($k in $i.Metadata.Keys) { $md[$k] = $i.Metadata[$k] } }
            $date = { param($pattern) foreach ($k in $md.Keys) { if ($k -match $pattern) { $d = $md[$k] -as [datetime]; if ($d) { return (& $iso $d) } } } }
            $items.Add([ordered]@{
                kind = 'vault-secret'; name = $i.Name; store = "$($v.ModuleName -replace '^Microsoft\.PowerShell\.', '') vault $($v.Name)"
                storeType = 'secretmanagement'; vault = $v.Name; module = $v.ModuleName; valueType = "$($i.Type)"
                location = "${computer}: SecretManagement vault $($v.Name) (user $env:USERNAME)"
                metadataKeys = @($md.Keys | Sort-Object)
                expiresAt = (& $date 'expir'); createdAt = (& $date 'creat'); updatedAt = (& $date 'rotat|updat|chang|modif')
            })
        }
    }
}

# ---- 2. Secret files (never opened) ----
$seen = @{}
function Add-SecretFile($file, $note, $copyOf) {
    $full = $file.FullName
    if ($seen[$full.ToLowerInvariant()]) { return }
    $seen[$full.ToLowerInvariant()] = $true
    $e = [ordered]@{ kind = 'secret-file'; name = $file.Name; store = (Split-Path -Parent $full); storeType = 'file'; location = "${computer}:$full"
                     createdAt = (& $iso $file.CreationTimeUtc); updatedAt = (& $iso $file.LastWriteTimeUtc); note = $note }
    if ($copyOf) { $e.copyOf = $copyOf }
    $items.Add($e)
}
function Add-SecretPath([string]$path, [string]$filter = '*', [bool]$recurse = $true, [string]$note, $copyOf, [switch]$Quiet) {
    try {
        $full = & $resolve $path
        if (-not $full -or -not (Test-Path -LiteralPath $full)) { if (-not $Quiet) { $script:errors += "secret path not found (or no access): $path" }; return }
        $item = Get-Item -LiteralPath $full -Force
        if ($item -is [IO.FileInfo]) { Add-SecretFile $item $note $copyOf; return }
        $files = @(Get-ChildItem -LiteralPath $full -File -Force -Filter $filter -Recurse:$recurse -ErrorAction SilentlyContinue | Select-Object -First 500)
        foreach ($f in $files) { Add-SecretFile $f $note $null }
    } catch { $script:errors += "secret path ${path}: $($_.Exception.Message)" }
}
Add-SecretPath (& $setting 'C360_LUNA_PIN_FILE' './local/secrets/luna-co-pin') -note 'c360 Docker secret file (Luna Crypto Officer password)' -copyOf @{ vault = $c360Vault; name = 'luna-co-pin' } -Quiet
Add-SecretPath (& $setting 'C360_F360_SECRET_FILE' './local/secrets/f360-client-secret') -note 'c360 Docker secret file (Entra collector client secret)' -copyOf @{ vault = $c360Vault; name = 'f360-client-secret' } -Quiet
# Commercial CA collector secrets: listed only once they hold a value (an empty file means that collector is off).
foreach ($v in @(@{ s = 'C360_DIGICERT_HOST_SECRET_FILE'; d = './local/secrets/digicert-api-key'; n = 'digicert-api-key'; w = 'DigiCert CertCentral API key' },
                 @{ s = 'C360_SECTIGO_HOST_SECRET_FILE'; d = './local/secrets/sectigo-secret'; n = 'sectigo-secret'; w = 'Sectigo Certificate Manager client secret or password' })) {
    $p = & $resolve (& $setting $v.s $v.d)
    if ($p -and (Test-Path -LiteralPath $p -PathType Leaf) -and (Get-Item -LiteralPath $p -Force).Length -gt 0) {
        Add-SecretPath $p -note "c360 Docker secret file ($($v.w))" -copyOf @{ vault = $c360Vault; name = $v.n } -Quiet
    }
}
$luna = & $setting 'C360_LUNA_CLIENT_DIR' $null
if ($luna) { foreach ($n in 'Chrystoki.conf', 'crystoki.ini') { Add-SecretPath $luna -filter $n -recurse $false -note 'Thales DPoD client configuration (holds the service client secret)' -Quiet } }
$acme = & $setting 'C360_POSH_ACME_DIR' $null
if ($acme) { foreach ($n in 'acct.json', '*.key', '*.pfx') { Add-SecretPath $acme -filter $n -recurse $true -note 'Posh-ACME (Let''s Encrypt) account or certificate key' -Quiet } }
foreach ($p in ((& $setting 'C360_SECRET_FILES' '') -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) { Add-SecretPath $p -note 'listed in C360_SECRET_FILES' }
foreach ($f in @($Config.files)) { if ($f.path) { Add-SecretPath $f.path -filter ($f.filter ?? '*') -recurse ([bool]($f.recurse ?? $true)) -note $f.note } }

@{ collector = 'secrets'; certificates = @(); keys = @(); secrets = @($items); errors = $errors }
