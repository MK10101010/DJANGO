[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PSScriptRoot 'network_flows.csv'),
    [ValidateRange(1, 65535)]
    [int]$DynamicPortStart = 49152
)

$ErrorActionPreference = 'Stop'
$hostName = $env:COMPUTERNAME
if ([string]::IsNullOrWhiteSpace($hostName)) {
    throw 'Could not determine this computer name.'
}

$capturedAt = [DateTimeOffset]::UtcNow.ToString('o')
$header = 'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id'
$connections = @(
    Get-NetTCPConnection -State Established -ErrorAction Stop |
        Sort-Object LocalAddress, LocalPort, RemoteAddress, RemotePort
)

$flows = @(
    foreach ($connection in ($connections | Select-Object -First 5000)) {
        $localAddressText = ([string]$connection.LocalAddress -split '%')[0]
        $remoteAddressText = ([string]$connection.RemoteAddress -split '%')[0]
        [System.Net.IPAddress]$localAddress = $null
        [System.Net.IPAddress]$remoteAddress = $null

        if (
            -not [System.Net.IPAddress]::TryParse($localAddressText, [ref]$localAddress) -or
            -not [System.Net.IPAddress]::TryParse($remoteAddressText, [ref]$remoteAddress)
        ) {
            throw "Could not parse a TCP connection address: $localAddressText -> $remoteAddressText"
        }

        if ($localAddress.IsIPv4MappedToIPv6) {
            $localAddress = $localAddress.MapToIPv4()
        }
        if ($remoteAddress.IsIPv4MappedToIPv6) {
            $remoteAddress = $remoteAddress.MapToIPv4()
        }

        $localAddressText = $localAddress.ToString()
        $remoteAddressText = $remoteAddress.ToString()
        if ($localAddressText -in @('0.0.0.0', '::') -or $remoteAddressText -in @('0.0.0.0', '::')) {
            continue
        }

        # TCP connection snapshots do not reveal per-connection bytes or definitive flow direction.
        $direction = if ([int]$connection.LocalPort -ge $DynamicPortStart) {
            'egress'
        }
        else {
            'ingress'
        }
        $identity = '{0}|{1}|{2}|{3}|{4}|{5}' -f `
            $capturedAt, $hostName, $localAddressText, $connection.LocalPort, `
            $remoteAddressText, $connection.RemotePort
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString(
                $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($identity))
            ).Replace('-', '').ToLowerInvariant()
        }
        finally {
            $sha256.Dispose()
        }

        [pscustomobject]@{
            host = $hostName
            timestamp = $capturedAt
            source_ip = $localAddressText
            destination_ip = $remoteAddressText
            bytes = 0
            direction = $direction
            action = 'ACCEPT'
            flow_id = $hash
        }
    }
)

$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}

if ($flows.Count -eq 0) {
    [System.IO.File]::WriteAllText(
        $OutputPath,
        "$header`r`n",
        [System.Text.UTF8Encoding]::new($false)
    )
    Write-Warning "No established TCP connections were found. Wrote an empty CSV to $OutputPath."
    return
}

$flows | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8 -Force
if ($connections.Count -gt 5000) {
    Write-Warning "Found $($connections.Count) established connections; exported the first 5000."
}

Write-Output "Exported $($flows.Count) established TCP connection(s) to $OutputPath."
Write-Warning 'Get-NetTCPConnection does not provide per-connection byte counts. The exported bytes column is 0; do not use these rows to interpret traffic volume or egress outliers.'
Write-Warning "Direction is inferred from whether the local port is at least $DynamicPortStart; adjust -DynamicPortStart if this host uses a different dynamic-port range."
