$ErrorActionPreference = 'Stop'

$endpoint = $env:SIEM_TELEMETRY_URL
$token = $env:TELEMETRY_INGEST_TOKEN
if ([string]::IsNullOrWhiteSpace($endpoint) -or [string]::IsNullOrWhiteSpace($token)) {
    throw 'Set SIEM_TELEMETRY_URL and TELEMETRY_INGEST_TOKEN before running the collector.'
}
if (-not ([uri]$endpoint).IsAbsoluteUri -or ([uri]$endpoint).Scheme -ne 'https') {
    throw 'SIEM_TELEMETRY_URL must be an absolute HTTPS URL.'
}

$channels = @(
    @{
        LogName = 'Security'
        Source = 'WindowsSecurity'
        Ids = @(4624, 4625, 4672, 4688, 4740, 4720, 4726, 4728, 4732, 4719, 1102, 4698)
    },
    @{
        LogName = 'Security'
        Source = 'WindowsFirewall'
        Ids = @(5152, 5156, 5157)
    },
    @{
        LogName = 'System'
        Source = 'WindowsSystem'
        Ids = @(7045)
    },
    @{
        LogName = 'Microsoft-Windows-PowerShell/Operational'
        Source = 'WindowsPowerShell'
        Ids = @(4103, 4104)
    },
    @{
        LogName = 'Microsoft-Windows-Windows Defender/Operational'
        Source = 'WindowsDefender'
        Ids = @(1116, 1117, 5007)
    }
)
$startTime = (Get-Date).AddMinutes(-5)
$records = [System.Collections.Generic.List[object]]::new()
foreach ($channel in $channels) {
    try {
        $channelRecords = @(Get-WinEvent -FilterHashtable @{
            LogName = $channel.LogName
            Id = $channel.Ids
            StartTime = $startTime
        } -ErrorAction Stop)
        foreach ($record in $channelRecords) {
            $records.Add([pscustomobject]@{
                Record = $record
                Source = $channel.Source
                LogName = $channel.LogName
            })
        }
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            Write-Warning "Unable to read $($channel.LogName): $($_.Exception.Message)"
        }
    }
}

$events = foreach ($eventItem in ($records | Sort-Object { $_.Record.TimeCreated } -Descending | Select-Object -First 250)) {
    $record = $eventItem.Record
    [xml]$xml = $record.ToXml()
    $data = @{}
    foreach ($dataItem in $xml.Event.EventData.Data) {
        if ($dataItem.Name) {
            $data[[string]$dataItem.Name] = [string]$dataItem.'#text'
        }
    }

    $account = $data['TargetUserName']
    if ([string]::IsNullOrWhiteSpace($account)) {
        $account = $data['SubjectUserName']
    }
    if ([string]::IsNullOrWhiteSpace($account)) {
        $account = $data['User']
    }
    if ([string]::IsNullOrWhiteSpace($account)) {
        $account = $data['AccountName']
    }
    $sourceIp = $data['IpAddress']
    if ([string]::IsNullOrWhiteSpace($sourceIp)) {
        $sourceIp = $data['ClientAddress']
    }
    if ([string]::IsNullOrWhiteSpace($sourceIp)) {
        $sourceIp = $data['SourceAddress']
    }
    if ([string]::IsNullOrWhiteSpace($sourceIp) -or $sourceIp -in @('-', '::1', '127.0.0.1')) {
        $sourceIp = $null
    }
    $logonType = $null
    if ($data['LogonType'] -match '^\d+$') {
        $logonType = [int]$data['LogonType']
    }
    $details = (($data.Keys | Sort-Object | ForEach-Object { "$_=$($data[$_])" }) -join '; ')
    if ($details.Length -gt 4000) {
        $details = $details.Substring(0, 4000)
    }

    @{
        host = [string]$record.MachineName
        source = $eventItem.Source
        source_event_id = "$($eventItem.LogName):$($record.RecordId)"
        event_id = [string]$record.Id
        timestamp = $record.TimeCreated.ToUniversalTime().ToString('o')
        details = $details
        account = [string]$account
        source_ip = $sourceIp
        logon_type = $logonType
    }
}

if ($events.Count -gt 0) {
    $body = @{ events = @($events) } | ConvertTo-Json -Depth 5
    Invoke-RestMethod -Method Post `
        -Uri $endpoint `
        -Headers @{ Authorization = "Bearer $token" } `
        -ContentType 'application/json' `
        -Body $body | Out-Null
}