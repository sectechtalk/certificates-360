#requires -Version 7.0
<#
.SYNOPSIS
  Let's Encrypt from inside the c360 container (Posh-ACME). Issues a certificate for a CSR whose private key stays
  wherever it was made (Luna HSM, a PC's TPM). Staging by default; -Production for a real certificate.
.DESCRIPTION
  DNS-01 validation. -Plugin Manual (default) prints the TXT record to create at your DNS provider and waits for you, so run it
  interactively. Posh-ACME state lives in /data/posh-acme (mounted from the Docker host), so the existing ACME accounts are used.
  The issued certificate is copied next to the CSR in /data/csr (= data\csr in the repo on the Docker host).
.EXAMPLE
  docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/www.example.com.csr
  docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/www.example.com.csr -Production
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CsrPath,
    [switch]$Production,
    [string]$Plugin = 'Manual',
    [hashtable]$PluginArgs = @{},
    [string]$Contact = $env:C360_ACME_CONTACT   # .env C360_ACME_CONTACT; only needed for a new ACME account
)
$ErrorActionPreference = 'Stop'
Import-Module Posh-ACME
if (-not (Test-Path $CsrPath)) { throw "CSR not found: $CsrPath" }
Set-PAServer ($Production ? 'LE_PROD' : 'LE_STAGE')
if (-not (Get-PAAccount)) {
    if (-not $Contact) { throw 'No ACME account yet: pass -Contact or set C360_ACME_CONTACT in .env' }
    New-PAAccount -AcceptTOS -Contact $Contact | Out-Null }
$cert = New-PACertificate -CSRPath $CsrPath -Plugin $Plugin -PluginArgs $PluginArgs -Verbose:$false
if (-not $cert) { throw 'No certificate returned (validation failed or still pending).' }
$dest = Join-Path (Split-Path $CsrPath) ("{0}.{1}.cer" -f [IO.Path]::GetFileNameWithoutExtension($CsrPath), ($Production ? 'prod' : 'staging'))
Copy-Item $cert.CertFile $dest -Force
Copy-Item $cert.ChainFile ([IO.Path]::ChangeExtension($dest, '.chain.cer')) -Force
Write-Host "Issued: $($cert.Subject)  expires $($cert.NotAfter)  -> $dest"
Write-Host 'c360 picks it up on the next collection (file source reads /data/posh-acme).'
