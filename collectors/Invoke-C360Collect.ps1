#requires -Version 7.0
<#
.SYNOPSIS
  Runs c360 collectors on THIS computer and writes one envelope per source into the c360 inbox. Read-only.
.DESCRIPTION
  Every source only reads. Nothing is created, changed or restarted anywhere. Each source is optional: a source that
  can't reach its system still writes an envelope that carries the error, so the dashboard shows it.
    pkilab   bridge: a lab inventory file (pkilab.inventory in the config) split into one envelope per
             lab source (adcs, ejbca, openbao, kubernetes, aws, azure, endpoint). Certificates only.
    luna     Thales Luna Cloud HSM partition: key pairs (private+public object = one key) with their HSM attributes, and
             every certificate object. Reads the Crypto Officer password from SecretStore; never prints it.
    ct       Certificate Transparency logs via Cert Spotter: every publicly logged certificate for your domains
             (this is how Let's Encrypt certificates are enumerated; Let's Encrypt has no list API).
    file     certificate files on disk (e.g. the Posh-ACME folder holding the Let's Encrypt certificate).
    tlsscan  TLS sweep: the certificate each host:port in tlsscan.targets presents (TLS handshake only, read-only).
    servicenow  ServiceNow "Certificate Revocation" requests (one read-only Table API GET; login from the host vault).
    windows  Windows certificate stores, with where each private key lives (TPM, smart card, software) and
             whether it is exportable.
    secrets  Secret NAMES and locations on this computer: every SecretManagement vault (Get-SecretInfo only) and
             secret files (path and dates only; never opened). No value is ever read.
  Settings: collectors\c360.config.json (copy of c360.config.sample.json; holds no secrets).
.EXAMPLE
  .\Invoke-C360Collect.ps1
  .\Invoke-C360Collect.ps1 -Source luna, ct
#>
[CmdletBinding()]
param(
    # No ValidateSet: `pwsh -File ... -Source ct,luna` passes "ct,luna" as ONE string, so it is split and checked below.
    [string[]]$Source = @('pkilab', 'luna', 'ct', 'file', 'windows'),
    [string]$ConfigPath = ($env:C360_CONFIG ?? (Join-Path $PSScriptRoot 'c360.config.json')),
    [string]$Inbox
)
$ErrorActionPreference = 'Stop'
$valid = 'pkilab', 'luna', 'ct', 'file', 'tlsscan', 'windows', 'servicenow', 'secrets'
$Source = @($Source | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$bad = $Source | Where-Object { $_ -notin $valid }
if ($bad) { throw "Unknown source(s): $($bad -join ', '). Valid: $($valid -join ', ')" }
Import-Module (Join-Path $PSScriptRoot 'C360.Collector.psm1') -Force
if ($IsWindows) { . (Join-Path $PSScriptRoot '..\tools\C360.LocalModules.ps1') }   # modules on this computer before OneDrive copies
if (-not (Test-Path $ConfigPath)) {
    Write-Warning "No $ConfigPath; using c360.config.sample.json. Copy it to c360.config.json to change settings."
    $ConfigPath = Join-Path $PSScriptRoot 'c360.config.sample.json'
}
$cfg = Get-Content $ConfigPath -Raw | ConvertFrom-Json
if (-not $Inbox) { $Inbox = if ($env:C360_INBOX) { $env:C360_INBOX } elseif ($cfg.inbox) { $cfg.inbox } else { Join-Path (Split-Path -Parent $PSScriptRoot) 'data' 'inbox' } }

$results = foreach ($s in $Source) {
    $parts = try { & (Join-Path $PSScriptRoot "sources\$s.ps1") -Config $cfg.$s }
             catch { @{ collector = $s; errors = @("$s failed: $($_.Exception.Message)") } }
    foreach ($part in @($parts)) {
        # Index with ['name']: on a hashtable, .keys would be the hashtable's own key list.
        $envelope = New-C360Envelope -Collector ($part['collector'] ?? $s) -Certificates $part['certificates'] -Keys $part['keys'] -Errors $part['errors']
        if ($part['collectedAt']) { $envelope.collectedAt = $part['collectedAt'] }
        if ($part['requests']) { $envelope.requests = @($part['requests'] | Where-Object { $_ }) }
        if ($part.Contains('secrets')) { $envelope.secrets = @($part['secrets'] | Where-Object { $_ }) }
        $file = Write-C360Envelope -Envelope $envelope -Inbox $Inbox
        [pscustomobject]@{ Collector = $envelope.collector; Certificates = $envelope.certificates.Count; Keys = $envelope.keys.Count; Requests = @($envelope['requests']).Where({ $_ }).Count; Secrets = @($envelope['secrets']).Where({ $_ }).Count
                           Problems = ($envelope.errors -join ' | '); File = $file }
    }
}
$results | Format-Table Collector, Certificates, Keys, Requests, Secrets, Problems -AutoSize -Wrap | Out-Host
Write-Host "Inbox: $Inbox"
