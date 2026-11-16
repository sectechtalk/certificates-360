# TLS sweep: connects to each target host and port, completes a TLS handshake and records the certificate the server
# presents. Read-only: it sends a TLS ClientHello and nothing else (no HTTP request, no login), accepts any certificate
# only to read it, and closes the connection. Runs in the c360 container on the Docker host.
#
# Config (tlsscan in the container config):
#   "tlsscan": { "targets": [ { "cidr": "192.0.2.0/24", "ports": [443, 8443] }, { "host": "nas.example.test", "ports": [443] } ],
#                "timeoutMs": 1500, "throttle": 64 }
# No targets = nothing to do (empty envelope, no error). A CIDR may be at most /22 (1024 addresses).
param($Config)
$targets = @($Config.targets ?? @())
$timeout = [int]($Config.timeoutMs ?? 1500)
$throttle = [int]($Config.throttle ?? 64)
$errors = @()

function Expand-Cidr([string]$cidr) {
    $ip, $bits = $cidr -split '/'
    $bits = [int]$bits
    if ($bits -lt 22 -or $bits -gt 32) { throw "CIDR $cidr must be /22 to /32" }
    $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()
    [uint32]$base = ([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]
    [uint32]$mask = if ($bits -eq 32) { [uint32]::MaxValue } else { [uint32]::MaxValue -shl (32 - $bits) }
    $net = $base -band $mask
    $count = [math]::Pow(2, 32 - $bits)
    # Skip the network and broadcast addresses for /30 and larger.
    $first = if ($count -gt 2) { 1 } else { 0 }; $last = if ($count -gt 2) { $count - 2 } else { $count - 1 }
    for ($i = $first; $i -le $last; $i++) {
        $v = $net + [uint32]$i
        '{0}.{1}.{2}.{3}' -f (($v -shr 24) -band 255), (($v -shr 16) -band 255), (($v -shr 8) -band 255), ($v -band 255)
    }
}

$jobs = foreach ($t in $targets) {
    $ports = @($t.ports ?? @(443))
    $hosts = try { if ($t.cidr) { @(Expand-Cidr $t.cidr) } elseif ($t.host) { @($t.host) } else { throw 'target needs cidr or host' } }
             catch { $errors += "tlsscan target $($t.cidr ?? $t.host): $($_.Exception.Message)"; @() }
    foreach ($h in $hosts) { foreach ($p in $ports) { [pscustomobject]@{ Host = "$h"; Port = [int]$p } } }
}
$jobs = @($jobs)
if ($jobs.Count -gt 8192) { $errors += "tlsscan: $($jobs.Count) host:port pairs is over the 8192 limit; nothing scanned"; $jobs = @() }

$found = $jobs | ForEach-Object -ThrottleLimit $throttle -Parallel {
    $j = $_; $to = $using:timeout
    $tcp = [System.Net.Sockets.TcpClient]::new()
    try {
        if (-not $tcp.ConnectAsync($j.Host, $j.Port).Wait($to)) { return }
        $stream = $tcp.GetStream(); $stream.ReadTimeout = $to; $stream.WriteTimeout = $to
        # Synchronous handshake on purpose: the accept-any callback then runs on this runspace's own thread
        # (a PowerShell script block called from a thread-pool thread has no runspace and fails).
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] { param($s, $c, $ch, $e) $true }
        $ssl = [System.Net.Security.SslStream]::new($stream, $false, $cb)
        try {
            $ssl.AuthenticateAsClient($j.Host)
            $cert = $ssl.RemoteCertificate
            if ($cert) { [pscustomobject]@{ Target = "$($j.Host):$($j.Port)"; Der = [Convert]::ToBase64String($cert.GetRawCertData()) } }
        } catch { } finally { $ssl.Dispose() }
    } catch { } finally { $tcp.Dispose() }
}

$certs = foreach ($f in @($found | Where-Object { $_ })) {
    [ordered]@{ der = $f.Der; location = "tls://$($f.Target)"; target = $f.Target }
}
@{ collector = 'tlsscan'; certificates = @($certs); keys = @(); errors = $errors }
