$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ("MarshRollbackTest-" + [guid]::NewGuid())
$destination = Join-Path $root 'destination'
$backup = Join-Path $root 'backup'
$tamperedBackup = Join-Path $root 'tampered-backup'

try {
    New-Item -ItemType Directory -Path $destination -Force | Out-Null
    Set-Content (Join-Path $destination 'service.exe') 'old-service'

    . (Join-Path $PSScriptRoot '..\rollback-service-files.ps1')

    $manifest = @(New-MarshServiceFileBackup `
        -SourceDirectory $destination `
        -BackupDirectory $backup `
        -FileNames @('service.exe', 'client.exe'))

    if ($manifest.Count -ne 2 -or -not $manifest[0].Existed -or $manifest[1].Existed) {
        throw 'Backup manifest did not record existing and absent files correctly.'
    }
    if ($manifest[0].Sha256 -ne (Get-FileHash (Join-Path $backup 'service.exe') -Algorithm SHA256).Hash) {
        throw 'Backup manifest SHA-256 does not match the saved backup.'
    }
    if (-not (Test-Path (Join-Path $backup 'manifest.json') -PathType Leaf)) {
        throw 'Backup manifest file was not persisted.'
    }

    Set-Content (Join-Path $destination 'service.exe') 'replacement-service'
    Set-Content (Join-Path $destination 'client.exe') 'replacement-client'

    Restore-MarshServiceFiles `
        -BackupDirectory $backup `
        -DestinationDirectory $destination `
        -Manifest $manifest

    if ((Get-Content (Join-Path $destination 'service.exe') -Raw).Trim() -ne 'old-service') {
        throw 'Existing service executable was not restored.'
    }
    if (Test-Path (Join-Path $destination 'client.exe')) {
        throw 'New client executable should have been removed during rollback.'
    }

    New-Item -ItemType Directory -Path $tamperedBackup | Out-Null
    Copy-Item (Join-Path $backup 'service.exe') $tamperedBackup
    Copy-Item (Join-Path $backup 'manifest.json') $tamperedBackup
    Set-Content (Join-Path $tamperedBackup 'service.exe') 'tampered'
    $tamperRejected = $false
    try {
        Restore-MarshServiceFiles `
            -BackupDirectory $tamperedBackup `
            -DestinationDirectory $destination `
            -Manifest $manifest
    }
    catch {
        $tamperRejected = $_.Exception.Message -like '*integrity check failed*'
    }
    if (-not $tamperRejected) {
        throw 'Tampered rollback backup was not rejected.'
    }

    $traversalRejected = $false
    try {
        New-MarshServiceFileBackup `
            -SourceDirectory $destination `
            -BackupDirectory (Join-Path $root 'bad-backup') `
            -FileNames @('..\outside.exe')
    }
    catch {
        $traversalRejected = $true
    }
    if (-not $traversalRejected) {
        throw 'Path traversal filename was not rejected.'
    }

    Write-Host 'PowerShell backup and rollback tests passed.' -ForegroundColor Green
}
finally {
    Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
}
