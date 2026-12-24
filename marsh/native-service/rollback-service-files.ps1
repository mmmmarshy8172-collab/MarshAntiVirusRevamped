Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-MarshServiceFileBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SourceDirectory,
        [Parameter(Mandatory)][string]$BackupDirectory,
        [Parameter(Mandatory)][string[]]$FileNames
    )

    if ($FileNames.Count -eq 0) {
        throw 'At least one service filename is required.'
    }

    $seen = @{}
    foreach ($name in $FileNames) {
        if ([string]::IsNullOrWhiteSpace($name) -or [IO.Path]::GetFileName($name) -ne $name -or $name -in @('.', '..')) {
            throw "Invalid service filename: $name"
        }
        if ($seen.ContainsKey($name)) {
            throw "Duplicate service filename: $name"
        }
        $seen[$name] = $true
    }

    if (-not (Test-Path -LiteralPath $SourceDirectory -PathType Container)) {
        throw "Service source directory does not exist: $SourceDirectory"
    }

    if (Test-Path -LiteralPath $BackupDirectory) {
        throw "Backup directory already exists: $BackupDirectory"
    }

    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    $manifest = @()

    try {
        foreach ($name in $FileNames) {
            $source = Join-Path $SourceDirectory $name
            $backup = Join-Path $BackupDirectory $name
            $existed = Test-Path -LiteralPath $source -PathType Leaf
            $hash = $null

            if ($existed) {
                Copy-Item -LiteralPath $source -Destination $backup
                $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
                $backupHash = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash

                if ($sourceHash -ne $backupHash) {
                    throw "Backup verification failed for $name."
                }
                $hash = $sourceHash
            }
            elseif (Test-Path -LiteralPath $source) {
                throw "Refusing to back up a non-file service path: $name"
            }

            $manifest += [PSCustomObject]@{
                Name = $name
                Existed = $existed
                Sha256 = $hash
            }
        }

        $manifestPath = Join-Path $BackupDirectory 'manifest.json'
        $manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
        return $manifest
    }
    catch {
        Remove-Item -LiteralPath $BackupDirectory -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
}

function Restore-MarshServiceFiles {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BackupDirectory,
        [Parameter(Mandatory)][string]$DestinationDirectory,
        [Parameter(Mandatory)][object[]]$Manifest
    )

    if (-not (Test-Path -LiteralPath $BackupDirectory -PathType Container)) {
        throw "Rollback backup directory is missing: $BackupDirectory"
    }
    if (-not (Test-Path -LiteralPath $DestinationDirectory -PathType Container)) {
        throw "Rollback destination directory is missing: $DestinationDirectory"
    }

    $seen = @{}
    foreach ($item in $Manifest) {
        $name = [string]$item.Name
        if ([string]::IsNullOrWhiteSpace($name) -or [IO.Path]::GetFileName($name) -ne $name -or $name -in @('.', '..')) {
            throw "Invalid rollback filename: $name"
        }
        if ($seen.ContainsKey($name)) {
            throw "Duplicate rollback filename: $name"
        }
        $seen[$name] = $true

        $destination = Join-Path $DestinationDirectory $name
        $backup = Join-Path $BackupDirectory $name

        if ([bool]$item.Existed) {
            if (-not (Test-Path -LiteralPath $backup -PathType Leaf)) {
                throw "Required rollback backup is missing: $name"
            }

            $expected = [string]$item.Sha256
            if ($expected -notmatch '^[A-Fa-f0-9]{64}$') {
                throw "Rollback manifest has an invalid SHA-256 value for $name."
            }

            $backupHash = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash
            if ($backupHash -ne $expected) {
                throw "Rollback backup integrity check failed for $name. Backup retained at $backup"
            }

            $temporary = "$destination.rollback"
            try {
                Copy-Item -LiteralPath $backup -Destination $temporary -Force
                $temporaryHash = (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash
                if ($temporaryHash -ne $expected) {
                    throw "Temporary rollback copy verification failed for $name."
                }
                Move-Item -LiteralPath $temporary -Destination $destination -Force

                $actual = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
                if ($actual -ne $expected) {
                    throw "Rollback verification failed for $name. Backup retained at $backup"
                }
            }
            finally {
                Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
            }
        }
        elseif (Test-Path -LiteralPath $destination -PathType Leaf) {
            Remove-Item -LiteralPath $destination -Force
        }
        elseif (Test-Path -LiteralPath $destination) {
            throw "Refusing to remove a non-file rollback destination: $name"
        }
    }
}
