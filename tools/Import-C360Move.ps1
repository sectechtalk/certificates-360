#requires -Version 7.0
<#
.SYNOPSIS
  Puts a bundle from tools\Export-C360Move.ps1 on this computer, the new c360 Docker host. Ends with PASS or FAIL.
.DESCRIPTION
  Run it on the new host, in PowerShell 7, from the c360 folder (git pull first). It asks for the bundle's passphrase,
  then:
    1. Vault: installs Microsoft.PowerShell.SecretManagement and SecretStore for you if missing, registers the vault
       with the old host's name if missing, and stores the secrets c360 uses (list below) with their type and
       metadata. Other secrets in the old vault (lab and admin logins) are left out: a c360 host should not hold them.
       -AllSecrets takes every one. A secret that already exists here is kept (use -Force to overwrite).
       SecretStore may ask for its own password.
    2. .env: written from the old host's, with C360_HOST set to this computer's name and every folder below pointed
       at .\local\<name>. An existing .env is kept as .env.before-move-<time>.
    3. config\*.json and collectors\c360.config.json (existing ones are kept as *.before-move-<time>).
    4. Folders into .\local\: luna-client, posh-acme, lab-inventory, tls, ca-files (readable by you, SYSTEM and
       Administrators only). An existing folder is kept as <name>.before-move-<time>.
    5. data\: copied only when this c360 folder has no data yet (use -Force to merge over it).
  Then it deletes the bundle file (keep it with -KeepBundle). Empty the synced drive's trash afterwards.
  -SecretsOnly does step 1 alone (for example to refill a vault that was reset on a host already set up).
  Nothing is printed except names and counts. Next: scripts\Initialize-C360Host.ps1 -Apply, then docker compose up.
.EXAMPLE
  pwsh -NoProfile -File .\tools\Import-C360Move.ps1 -Path 'D:\move\c360-host.c360bundle'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [switch]$Force,
    [switch]$KeepBundle,
    [switch]$AllSecrets,
    [switch]$SecretsOnly   # only step 1 (the vault): leaves .env, config, local\ folders and data\ as they are
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'C360.LocalModules.ps1')   # modules on this computer before OneDrive copies
$fail = $null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
function Ok([string]$m) { Write-Host "ok   $m" -ForegroundColor Green }
function Bad([string]$m) { Write-Host "FAIL $m" -ForegroundColor Red; $script:fail = $m }
function Set-OwnerOnly([string]$dir) {
    & icacls $dir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
}
function New-Secure([string]$s) {
    $ss = [Security.SecureString]::new()
    foreach ($ch in $s.ToCharArray()) { $ss.AppendChar($ch) }
    $ss.MakeReadOnly(); $ss
}
function Backup([string]$p) { if (Test-Path $p) { Move-Item $p "$p.before-move-$stamp"; Write-Host "     kept the old one as $(Split-Path -Leaf $p).before-move-$stamp" } }

$folderNames = [ordered]@{
    C360_LUNA_CLIENT_DIR = 'luna-client'; C360_POSH_ACME_DIR = 'posh-acme'; C360_LAB_INVENTORY_DIR = 'lab-inventory'
    C360_TLS_DIR = 'tls'; C360_CA_FILES_DIR = 'ca-files'
}
# Vault secrets c360 itself reads (collectors, AD CS audit, Let's Encrypt DNS, public TLS, ServiceNow import).
$c360Secrets = @(  # names only, one per line
    'luna-co-pin'
    'f360-client-secret'
    'aws-c360-collector'
    'gcp-c360-collector'
    'digicert-api-key'
    'sectigo-secret'
    'ca-read'
    'c360-defender-secret'
    'c360-tls-deployer-secret'
    'godaddy-api-key'
    'godaddy-api-secret'
    'servicenow'
)
$work = Join-Path ([IO.Path]::GetTempPath()) ("c360-move-" + [guid]::NewGuid().ToString('n'))
try {
    if (-not (Test-Path (Join-Path $Repo 'compose.yaml'))) { throw "$Repo is not the c360 folder (no compose.yaml). Run this from the c360 folder." }
    if (-not (Test-Path $Path)) { throw "bundle not found: $Path" }

    # 0. Decrypt
    $all = [IO.File]::ReadAllBytes($Path)
    $magic = [Text.Encoding]::ASCII.GetBytes('C360MOVE1')
    if ($all.Length -lt 53 -or [Text.Encoding]::ASCII.GetString($all, 0, 9) -ne 'C360MOVE1') { throw "$Path is not a c360 move bundle" }
    $o = $magic.Length
    $salt = $all[$o..($o + 15)]; $o += 16
    $nonce = $all[$o..($o + 11)]; $o += 12
    $tag = $all[$o..($o + 15)]; $o += 16
    $cipher = [byte[]]::new($all.Length - $o); [Array]::Copy($all, $o, $cipher, 0, $cipher.Length)
    $p = Read-Host 'Passphrase of the bundle' -AsSecureString
    $key = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2([Text.Encoding]::UTF8.GetBytes([Net.NetworkCredential]::new('', $p).Password), [byte[]]$salt, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
    $plain = [byte[]]::new($cipher.Length)
    $gcm = [Security.Cryptography.AesGcm]::new($key, 16)
    try { $gcm.Decrypt([byte[]]$nonce, $cipher, [byte[]]$tag, $plain) } catch { throw 'wrong passphrase, or the file is damaged' } finally { $gcm.Dispose(); [Array]::Clear($key, 0, $key.Length) }
    New-Item -ItemType Directory -Force $work | Out-Null
    $zip = Join-Path $work 'bundle.zip'
    [IO.File]::WriteAllBytes($zip, $plain); [Array]::Clear($plain, 0, $plain.Length)
    $stage = Join-Path $work 'bundle'
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $stage)
    Remove-Item $zip -Force
    $m = Get-Content (Join-Path $stage 'manifest.json') -Raw | ConvertFrom-Json -AsHashtable
    if ($m.format -ne 'c360-move/1') { throw "unknown bundle format $($m.format)" }
    Ok "bundle from $($m.from), made $($m.made)"

    # 1. Vault
    foreach ($mod in 'Microsoft.PowerShell.SecretManagement', 'Microsoft.PowerShell.SecretStore') {
        if (-not (Get-Module -ListAvailable $mod)) { Install-Module $mod -Scope CurrentUser -Repository PSGallery -Force }
    }
    Import-Module Microsoft.PowerShell.SecretManagement
    $vault = $m.vault
    if (-not (Get-SecretVault -Name $vault -ErrorAction SilentlyContinue)) {
        Register-SecretVault -Name $vault -ModuleName Microsoft.PowerShell.SecretStore
        Write-Host "     registered vault $vault"
    }
    $have = @(Get-SecretInfo -Vault $vault | ForEach-Object Name)
    $added = 0; $kept = @(); $left = @()
    foreach ($s in $m.secrets) {
        if (-not $AllSecrets -and $c360Secrets -notcontains $s.name) { $left += $s.name; continue }
        if ($have -contains $s.name -and -not $Force) { $kept += $s.name; continue }
        $v = $s.value
        $secret = switch ($s.type) {
            'PSCredential' { [pscredential]::new([string]$v.username, (New-Secure ([string]$v.password))) }
            'ByteArray'    { [Convert]::FromBase64String([string]$v) }
            'Hashtable'    { [hashtable]$v }
            'SecureString' { New-Secure ([string]$v) }
            default        { [string]$v }
        }
        if ($s.metadata -and $s.metadata.Count) { Set-Secret -Vault $vault -Name $s.name -Secret $secret -Metadata ([hashtable]$s.metadata) }
        else { Set-Secret -Vault $vault -Name $s.name -Secret $secret }
        $added++
    }
    $m.secrets = $null
    Ok "vault ${vault}: $added secret(s) stored$(if ($kept) { "; kept existing: $($kept -join ', ')" })"
    if ($left) { Write-Host "     left out $($left.Count) secret(s) c360 does not use: $($left -join ', ') (-AllSecrets takes them)" }

    if ($SecretsOnly) { Ok 'secrets only: .env, config, local\ folders and data\ left as they are' }
    else {
    # 2. Folders into .\local\
    $local = Join-Path $Repo 'local'
    New-Item -ItemType Directory -Force $local | Out-Null
    $newPaths = @{}
    foreach ($k in $m.folders.Keys) {
        $src = Join-Path $stage "folders/$k"
        if (-not (Test-Path $src)) { continue }
        $name = $folderNames[$k]
        $dest = Join-Path $local $name
        Backup $dest
        Copy-Item $src $dest -Recurse -Force
        if ($k -in 'C360_LUNA_CLIENT_DIR', 'C360_POSH_ACME_DIR', 'C360_TLS_DIR') { Set-OwnerOnly $dest }
        $newPaths[$k] = "./local/$name"
        Ok "$k -> .\local\$name ($(@(Get-ChildItem $dest -Recurse -File).Count) file(s))"
    }

    # 3. .env
    $envFile = Join-Path $Repo '.env'
    $lines = Get-Content (Join-Path $stage 'env')
    $seen = @{}
    $out = foreach ($line in $lines) {
        if ($line -match '^\s*([A-Z0-9_]+)\s*=') {
            $k = $Matches[1]; $seen[$k] = $true
            if ($k -eq 'C360_HOST') { "C360_HOST=$($env:COMPUTERNAME)"; continue }
            if ($newPaths.ContainsKey($k)) { "$k=$($newPaths[$k])"; continue }
        }
        $line
    }
    if (-not $seen.C360_HOST) { $out += "C360_HOST=$($env:COMPUTERNAME)" }
    foreach ($k in $newPaths.Keys) { if (-not $seen[$k]) { $out += "$k=$($newPaths[$k])" } }
    Backup $envFile
    $out | Set-Content $envFile -Encoding utf8NoBOM
    Ok ".env written (C360_HOST=$($env:COMPUTERNAME); folders point at .\local)"

    # 4. Settings files
    $cfgSrc = Join-Path $stage 'config'
    $n = 0
    foreach ($f in Get-ChildItem $cfgSrc -File -ErrorAction SilentlyContinue) {
        $dest = Join-Path $Repo "config/$($f.Name)"; Backup $dest; Copy-Item $f.FullName $dest; $n++
    }
    $coll = Join-Path $stage 'collectors.c360.config.json'
    if (Test-Path $coll) { $dest = Join-Path $Repo 'collectors/c360.config.json'; Backup $dest; Copy-Item $coll $dest; $n++ }
    Ok "settings: $n file(s)"

    # 5. data\
    $dataSrc = Join-Path $stage 'data'
    if (Test-Path $dataSrc) {
        $data = Join-Path $Repo 'data'
        $existing = @(Get-ChildItem $data -Recurse -File -ErrorAction SilentlyContinue).Count
        if ($existing -and -not $Force) { Write-Host "     data\ already has $existing file(s) here; left as is (use -Force to merge the old host's data over it)" -ForegroundColor Yellow }
        else {
            New-Item -ItemType Directory -Force $data | Out-Null
            Copy-Item (Join-Path $dataSrc '*') $data -Recurse -Force
            Ok "data: $(@(Get-ChildItem $dataSrc -Recurse -File).Count) file(s)"
        }
    }
    }

    if (-not $KeepBundle) { Remove-Item $Path -Force; Ok "deleted $Path (empty the synced drive's trash too)" }
} catch {
    Bad $_.Exception.Message
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ''
if ($fail) { Write-Host "FAIL: $fail" -ForegroundColor Red; exit 1 }
Write-Host 'PASS: c360 host files and secrets are on this computer. Next: scripts\Initialize-C360Host.ps1 -Apply, then docker compose up -d --build.' -ForegroundColor Green
