#requires -Version 7.0
<#
.SYNOPSIS
  Packs everything a c360 Docker host holds outside the repo into ONE encrypted file, to move c360 to another
  computer. Read-only on this computer. Ends with PASS or FAIL.
.DESCRIPTION
  The image never holds secrets or the Luna client (see Dockerfile); they live on the Docker host. This script
  collects them so tools\Import-C360Move.ps1 can put them on the new host:
    - every secret in the SecretManagement vault named by C360_SECRET_VAULT in .env (values, type and metadata)
    - .env, config\*.json (not the samples), collectors\c360.config.json
    - the folders .env points at: C360_LUNA_CLIENT_DIR (Thales DPoD client), C360_POSH_ACME_DIR (ACME account
      keys), C360_LAB_INVENTORY_DIR, C360_TLS_DIR, C360_CA_FILES_DIR
    - data\ (AD CS targets, collector history), without *.log
  The file is encrypted with AES-256-GCM, key from your passphrase (PBKDF2-SHA256, 600,000 rounds). The passphrase is
  asked twice and never stored; without it the file is useless. Nothing is printed except names and counts.
  The plain copy exists only in your temp folder while the script runs and is deleted at the end.
  Put the file somewhere the new host can read (a synced drive, USB), import it there, then delete it and empty the
  synced drive's trash.
.EXAMPLE
  pwsh -NoProfile -File .\tools\Export-C360Move.ps1 -Path 'D:\move\c360-host.c360bundle'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
$fail = $null
function Ok([string]$m) { Write-Host "ok   $m" -ForegroundColor Green }
function Bad([string]$m) { Write-Host "FAIL $m" -ForegroundColor Red; $script:fail = $m }

# .env: KEY=value lines; a trailing "# comment" is ignored (same rules as scripts\Initialize-C360Host.ps1).
$envFile = Join-Path $Repo '.env'
if (-not (Test-Path $envFile)) { Bad "no .env in $Repo (run this from the c360 folder of the old host)"; Write-Host "`nFAIL: $fail"; exit 1 }
$dotenv = @{}
foreach ($line in Get-Content $envFile) {
    if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') }
}
function Resolve-Local($p) { if ([IO.Path]::IsPathRooted($p)) { $p } else { Join-Path $Repo $p } }
$vault = $dotenv.C360_SECRET_VAULT ?? 'c360'

$work = Join-Path ([IO.Path]::GetTempPath()) ("c360-move-" + [guid]::NewGuid().ToString('n'))
$stage = Join-Path $work 'bundle'
New-Item -ItemType Directory -Force $stage | Out-Null
try {
    # 1. Vault secrets
    Import-Module Microsoft.PowerShell.SecretManagement
    $infos = @(Get-SecretInfo -Vault $vault)
    $secrets = foreach ($i in $infos) {
        $type = "$($i.Type)"
        $value = switch ($type) {
            'PSCredential' { $c = Get-Secret -Vault $vault -Name $i.Name; @{ username = $c.UserName; password = $c.GetNetworkCredential().Password } }
            'ByteArray'    { [Convert]::ToBase64String([byte[]](Get-Secret -Vault $vault -Name $i.Name)) }
            'Hashtable'    { Get-Secret -Vault $vault -Name $i.Name -AsPlainText }
            default        { Get-Secret -Vault $vault -Name $i.Name -AsPlainText }   # String, SecureString
        }
        [ordered]@{ name = $i.Name; type = $type; metadata = $i.Metadata; value = $value }
    }
    Ok "vault ${vault}: $($infos.Count) secret(s): $(($infos.Name | Sort-Object) -join ', ')"

    # 2. Settings files
    $files = New-Object System.Collections.Generic.List[string]
    Copy-Item $envFile (Join-Path $stage 'env'); $files.Add('.env')
    $cfgOut = Join-Path $stage 'config'; New-Item -ItemType Directory -Force $cfgOut | Out-Null
    foreach ($f in Get-ChildItem (Join-Path $Repo 'config') -Filter *.json -File -ErrorAction SilentlyContinue | Where-Object Name -notlike '*.sample.json') {
        Copy-Item $f.FullName $cfgOut; $files.Add("config/$($f.Name)")
    }
    $collCfg = Join-Path $Repo 'collectors/c360.config.json'
    if (Test-Path $collCfg) { Copy-Item $collCfg (Join-Path $stage 'collectors.c360.config.json'); $files.Add('collectors/c360.config.json') }
    Ok "settings: $($files -join ', ')"

    # 3. Folders .env points at
    $folderVars = [ordered]@{
        C360_LUNA_CLIENT_DIR   = './local/luna-client'
        C360_POSH_ACME_DIR     = './local/posh-acme'
        C360_LAB_INVENTORY_DIR = './local/lab-inventory'
        C360_TLS_DIR           = './local/tls'
        C360_CA_FILES_DIR      = ''
    }
    $folders = [ordered]@{}
    foreach ($k in $folderVars.Keys) {
        $p = $dotenv[$k] ?? $folderVars[$k]
        if (-not $p) { continue }
        $full = Resolve-Local $p
        if (-not (Test-Path $full -PathType Container)) { Write-Host "     $k ($full) not found, skipped"; continue }
        $dest = Join-Path $stage "folders/$k"
        New-Item -ItemType Directory -Force $dest | Out-Null
        Copy-Item (Join-Path $full '*') $dest -Recurse -Force
        $n = @(Get-ChildItem $dest -Recurse -File).Count
        $folders[$k] = $n
        Ok "$k ($full): $n file(s)"
    }
    if (-not $folders.Contains('C360_LUNA_CLIENT_DIR')) { Write-Host '     note: no Luna client folder; the Luna collector will be off on the new host' -ForegroundColor Yellow }

    # 4. data\
    $data = Join-Path $Repo 'data'
    if (Test-Path $data) {
        $dest = Join-Path $stage 'data'
        New-Item -ItemType Directory -Force $dest | Out-Null
        Copy-Item (Join-Path $data '*') $dest -Recurse -Force -Exclude *.log
        Get-ChildItem $dest -Recurse -File -Filter *.log | Remove-Item -Force
        Ok "data: $(@(Get-ChildItem $dest -Recurse -File).Count) file(s)"
    }

    [ordered]@{
        format = 'c360-move/1'; from = $env:COMPUTERNAME; made = (Get-Date).ToUniversalTime().ToString('o'); vault = $vault
        secrets = @($secrets); files = @($files); folders = $folders
    } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $stage 'manifest.json') -Encoding utf8NoBOM
    $secrets = $null

    # 5. Zip + encrypt
    $zip = Join-Path $work 'bundle.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
    $plain = [IO.File]::ReadAllBytes($zip)

    $p1 = Read-Host 'Passphrase for the file (12+ characters; you type it again on the new host)' -AsSecureString
    $p2 = Read-Host 'Same passphrase again' -AsSecureString
    $s1 = [Net.NetworkCredential]::new('', $p1).Password; $s2 = [Net.NetworkCredential]::new('', $p2).Password
    if ($s1 -cne $s2) { Bad 'the two passphrases differ; nothing written' }
    elseif ($s1.Length -lt 12) { Bad 'passphrase shorter than 12 characters; nothing written' }
    else {
        $salt = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
        $nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(12)
        $key = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2([Text.Encoding]::UTF8.GetBytes($s1), $salt, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
        $cipher = [byte[]]::new($plain.Length); $tag = [byte[]]::new(16)
        $gcm = [Security.Cryptography.AesGcm]::new($key, 16)
        $gcm.Encrypt($nonce, $plain, $cipher, $tag); $gcm.Dispose()
        [Array]::Clear($key, 0, $key.Length); [Array]::Clear($plain, 0, $plain.Length)
        $magic = [Text.Encoding]::ASCII.GetBytes('C360MOVE1')
        $dir = Split-Path -Parent $Path
        if ($dir) { New-Item -ItemType Directory -Force $dir | Out-Null }
        $fs = [IO.File]::Create($Path)
        try { foreach ($b in $magic, $salt, $nonce, $tag, $cipher) { $fs.Write($b, 0, $b.Length) } } finally { $fs.Dispose() }
        Ok "wrote $Path ($([math]::Round((Get-Item $Path).Length / 1MB, 1)) MB, encrypted)"
    }
    $s1 = $s2 = $null
} catch {
    Bad $_.Exception.Message
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ''
if ($fail) { Write-Host "FAIL: $fail" -ForegroundColor Red; exit 1 }
Write-Host 'PASS: c360 host bundle written. Nothing on this computer was changed.' -ForegroundColor Green
