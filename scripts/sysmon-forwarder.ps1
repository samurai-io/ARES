param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https://')]
    [string]$AresBaseUrl,

    [string]$StatePath = "$env:ProgramData\ARES\sysmon-watermark.txt",
    [int]$BatchSize = 100
)

$ErrorActionPreference = 'Stop'
$apiKey = $env:ARES_SYSMON_INGEST_KEY
if ([string]::IsNullOrWhiteSpace($apiKey)) {
    throw 'Set ARES_SYSMON_INGEST_KEY in the service account environment.'
}
if ($BatchSize -lt 1 -or $BatchSize -gt 100) {
    throw 'BatchSize must be between 1 and 100.'
}

$stateDirectory = Split-Path -Parent $StatePath
New-Item -ItemType Directory -Force -Path $stateDirectory | Out-Null
$watermark = 0L
if (Test-Path -LiteralPath $StatePath) {
    $saved = Get-Content -LiteralPath $StatePath -Raw
    if ($saved -match '^\d+$') { $watermark = [long]$saved }
}

$filter = "*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventRecordID > $watermark]]"
$records = @(Get-WinEvent -LogName ForwardedEvents -FilterXPath $filter -Oldest -MaxEvents $BatchSize -ErrorAction SilentlyContinue)
if ($records.Count -eq 0) { exit 0 }

$allowed = @(
    'Image', 'ParentImage', 'ProcessId', 'ParentProcessId', 'User',
    'SourceIp', 'SourcePort', 'DestinationIp', 'DestinationPort', 'Protocol',
    'QueryName', 'QueryResults', 'TargetFilename', 'Hashes', 'DestinationHostname'
)
$events = foreach ($record in $records) {
    [xml]$xml = $record.ToXml()
    $details = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $name = [string]$field.Name
        if ($allowed -contains $name -and $null -ne $field.'#text') {
            $details[$name] = ([string]$field.'#text').Substring(0, [Math]::Min(1024, ([string]$field.'#text').Length))
        }
    }
    $details['record_id'] = [string]$record.RecordId
    $summary = "Sysmon Event $($record.Id)"
    if ($details.Image) { $summary += " · $($details.Image)" }
    if ($details.DestinationIp) { $summary += " · destination $($details.DestinationIp)" }
    [ordered]@{
        event_id = [int]$record.Id
        host_name = [string]$record.MachineName
        observed_at = $record.TimeCreated.ToUniversalTime().ToString('o')
        summary = $summary.Substring(0, [Math]::Min(500, $summary.Length))
        details = $details
    }
}

$body = @{ events = @($events) } | ConvertTo-Json -Depth 8 -Compress
$headers = @{ Authorization = "Bearer $apiKey" }
Invoke-RestMethod -Method Post -Uri "$($AresBaseUrl.TrimEnd('/'))/api/v1/ingest/sysmon" `
    -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 20 | Out-Null

$lastRecord = ($records | Measure-Object -Property RecordId -Maximum).Maximum
[System.IO.File]::WriteAllText($StatePath, [string]$lastRecord, [System.Text.Encoding]::ASCII)
