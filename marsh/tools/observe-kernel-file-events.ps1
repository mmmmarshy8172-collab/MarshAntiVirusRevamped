# Read-only Windows kernel file-I/O telemetry capture for Marsh.
# Uses the inbox ETW provider; it does NOT install a driver, block I/O, or modify files.
# Run from an elevated PowerShell window. Captures at most 30 seconds.
[CmdletBinding()]
param(
    [ValidateRange(5,30)]
    [int]$DurationSeconds = 10
)

$ErrorActionPreference = 'Stop'
$sessionName = 'MarshKernelFileObserver'
$providerGuid = '{EDD08927-9CC4-4E65-B970-C2560FB5C289}'
# Filename, file-I/O, operation-end, create, read, write, delete, rename, and new-file events.
$keywordMask = '0x1FF0'
$logman = Join-Path $env:SystemRoot 'System32\logman.exe'

if (-not (Test-Path -LiteralPath $logman)) {
    throw 'Windows logman.exe was not found.'
}
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell as Administrator, then run this observer again.'
}

& $logman query providers $providerGuid | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'This Windows installation did not report the Microsoft-Windows-Kernel-File ETW provider.'
}
& $logman query $sessionName -ets 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    throw "ETW session '$sessionName' already exists. Stop it before starting another capture."
}

$outDir = Join-Path $env:TEMP 'MarshKernelTelemetry'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$etlPath = Join-Path $outDir "kernel-file-$stamp.etl"
$summaryPath = Join-Path $outDir "kernel-file-$stamp-summary.json"

$started = $false
$captureStarted = Get-Date
try {
    # Targeted file-operation keywords, verbose level. The capture window is bounded.
    & $logman start $sessionName -ets -p $providerGuid $keywordMask '5' -o $etlPath
    if ($LASTEXITCODE -ne 0) {
        throw "Could not start the ETW session (logman exit code $LASTEXITCODE)."
    }
    $started = $true

    Write-Output "Capturing kernel file-I/O events for $DurationSeconds seconds. Perform ordinary test activity in the VM."
    Start-Sleep -Seconds $DurationSeconds
}
finally {
    if ($started) {
        & $logman stop $sessionName -ets | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "ETW stop returned exit code $LASTEXITCODE. Check active sessions with: logman query -ets"
        }
    }
}

if (-not (Test-Path -LiteralPath $etlPath)) {
    throw 'The ETW trace file was not created.'
}

# Read event metadata only. Do not print or export file paths or raw event payloads.
$events = @(Get-WinEvent -Path $etlPath -Oldest -ErrorAction Stop)
$counts = @(
    $events |
        Group-Object -Property Id |
        Sort-Object -Property Name |
        ForEach-Object {
            [pscustomobject]@{
                EventId = [int]$_.Name
                Count = [int]$_.Count
            }
        }
)

$summary = [pscustomobject]@{
    Provider = 'Microsoft-Windows-Kernel-File'
    ProviderGuid = $providerGuid
    CaptureStartedLocal = $captureStarted.ToString('o')
    CaptureEndedLocal = (Get-Date).ToString('o')
    CaptureDurationSeconds = $DurationSeconds
    KeywordMask = $keywordMask
    TotalEvents = $events.Count
    DistinctEventIds = $counts.Count
    CountsByEventId = $counts
    TraceFile = $etlPath
    Note = 'Read-only ETW telemetry. This is not a Marsh minifilter, enforcement, or proof of complete filesystem coverage.'
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
$summary | Format-List Provider,ProviderGuid,CaptureDurationSeconds,TotalEvents,DistinctEventIds,TraceFile
Write-Output "Summary: $summaryPath"
Write-Output 'No files were blocked, changed, deleted, or quarantined by this observer.'
