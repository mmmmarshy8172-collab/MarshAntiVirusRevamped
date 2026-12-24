Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$serviceName = 'MarshProtectionService'
$programFiles = $env:ProgramW6432
if ([string]::IsNullOrWhiteSpace($programFiles)) { $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) }
$EXPECTED_SOURCE = [IO.Path]::GetFullPath((Join-Path $programFiles 'MarshAntiVirus\resources\native-service'))
$actualSource = [IO.Path]::GetFullPath([IO.Path]::GetDirectoryName($PSCommandPath))
$serviceDirectory = Join-Path $programFiles 'MarshAntiVirus\Service'
$serviceExe = Join-Path $serviceDirectory 'MarshProtectionService.exe'
$clientExe = Join-Path $serviceDirectory 'MarshProtectionClient.exe'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$rollbackHelper = Join-Path $actualSource 'rollback-service-files.ps1'

$serviceWasPresent = $false
$serviceWasRunning = $false
$serviceCreated = $false
$backupReady = $false
$serviceStopConfirmed = $true
$serviceDeleteConfirmed = $true
$manifest = @()
$backupDirectory = $null

function Invoke-Sc {
    param([string[]]$ScArguments)
    & $script:sc @ScArguments
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($ScArguments -join ' ') failed with exit code $LASTEXITCODE."
    }
}

try {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required. Run the MarshAntiVirus installer using its normal UAC prompt.'
    }
    if (-not [string]::Equals($actualSource, $EXPECTED_SOURCE, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to install service binaries from an untrusted location: $actualSource"
    }

    if (-not (Test-Path -LiteralPath $rollbackHelper -PathType Leaf)) {
        throw 'The required rollback-service-files.ps1 helper is missing.'
    }
    . $rollbackHelper

    foreach ($file in @('MarshProtectionService.exe', 'MarshProtectionClient.exe')) {
        $sourceFile = Join-Path $actualSource $file
        if (-not (Test-Path -LiteralPath $sourceFile -PathType Leaf)) {
            throw "Required native service file is missing: $file"
        }
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($sourceFile)
        if ($version.FileVersion -notlike '0.5.11*' -or $version.ProductVersion -notlike '0.5.11*') {
            throw "Refusing to install stale or mismatched $file (file=$($version.FileVersion), product=$($version.ProductVersion)); expected 0.5.11."
        }
    }

    if (-not (Test-Path -LiteralPath $serviceDirectory)) {
        New-Item -ItemType Directory -Path $serviceDirectory -Force | Out-Null
    }

    & (Join-Path $env:SystemRoot 'System32\icacls.exe') $serviceDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the protected service-directory permissions.' }

    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        $serviceWasPresent = $true
        $serviceWasRunning = $existing.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running
        $existing.Close()
    }

    $backupDirectory = Join-Path $serviceDirectory ('.rollback-' + [guid]::NewGuid().ToString('N'))
    $manifest = @(New-MarshServiceFileBackup -SourceDirectory $serviceDirectory -BackupDirectory $backupDirectory -FileNames @('MarshProtectionService.exe', 'MarshProtectionClient.exe'))
    $backupReady = $true

    if ($serviceWasPresent) {
        $serviceStopConfirmed = $false
        $existing = Get-Service -Name $serviceName -ErrorAction Stop
        try {
            if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                $existing.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(25))
            }
            $existing.Refresh()
            if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                throw 'The previous Marsh service could not be confirmed stopped.'
            }
            $serviceStopConfirmed = $true
        }
        finally {
            $existing.Close()
        }
    }

    Copy-Item -LiteralPath (Join-Path $actualSource 'MarshProtectionService.exe') -Destination $serviceExe -Force
    Copy-Item -LiteralPath (Join-Path $actualSource 'MarshProtectionClient.exe') -Destination $clientExe -Force
    foreach ($file in @('MarshProtectionService.exe', 'MarshProtectionClient.exe')) {
        $sourceHash = (Get-FileHash -LiteralPath (Join-Path $actualSource $file) -Algorithm SHA256).Hash
        $installedPath = Join-Path $serviceDirectory $file
        $installedHash = (Get-FileHash -LiteralPath $installedPath -Algorithm SHA256).Hash
        if ($sourceHash -ne $installedHash) {
            throw "Installed copy verification failed for $file; refusing to register the service."
        }
    }
    & (Join-Path $env:SystemRoot 'System32\icacls.exe') $serviceExe /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-19:RX' '*S-1-5-32-545:RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply protected permissions to the service executable.' }
    & (Join-Path $env:SystemRoot 'System32\icacls.exe') $clientExe /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-19:RX' '*S-1-5-32-545:RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply protected permissions to the authenticated client executable.' }

    if (-not $serviceWasPresent) {
    # Keep the service disabled until its restrictive DACL is successfully installed.
    Invoke-Sc -ScArguments @('create', $serviceName, 'binPath=', ('"' + $serviceExe + '"'), 'start=', 'disabled', 'obj=', 'NT AUTHORITY\LocalService', 'DisplayName=', 'Marsh Protection Service')
    $serviceCreated = $true
    # Only SYSTEM and Administrators may start, stop, reconfigure, or delete the service.
    # Authenticated users retain read-only status/config queries used by the desktop client.
    # This blocks ordinary unelevated processes from stopping Marsh through the Service Control Manager.
    $serviceSddl = 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCRC;;;AU)'
    Invoke-Sc -ScArguments @('sdset', $serviceName, $serviceSddl)
    Invoke-Sc -ScArguments @('config', $serviceName, 'start=', 'auto')
    Invoke-Sc -ScArguments @('description', $serviceName, 'MarshAntiVirus read-only native verification and service IPC component')
    Invoke-Sc -ScArguments @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000')
    Invoke-Sc -ScArguments @('failureflag', $serviceName, '1')
    }

    Invoke-Sc -ScArguments @('start', $serviceName)

    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    do {
        $service = Get-Service -Name $serviceName -ErrorAction Stop
        if ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) { break }
        if ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            throw 'Marsh Protection Service stopped during startup. Windows service startup failed; see the Service Control Manager events for details.'
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    $service = Get-Service -Name $serviceName -ErrorAction Stop
    if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
        throw 'Marsh Protection Service did not reach RUNNING within 25 seconds.'
    }

    $statusOutput = & $clientExe --status 2>&1
    $clientExit = $LASTEXITCODE
    if ($clientExit -ne 0) {
        throw "The native client could not complete its authenticated service handshake (exit $clientExit): $($statusOutput -join ' ')"
    }
    $statusText = ($statusOutput -join "`n").Trim()
    try { $status = $statusText | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The native service returned an invalid status response: $statusText" }
    if (-not $status.ok -or $status.state -ne 'running' -or $status.version -ne '0.5.11') {
        throw "The authenticated native service health check failed or returned an unexpected version. Response: $statusText"
    }

    Remove-Item -LiteralPath $backupDirectory -Recurse -Force
    $backupReady = $false

    Write-Output 'SUCCESS: Marsh Protection Service 0.5.11 is installed, running as LocalService, and passed its authenticated health check.'
    exit 0
}
catch {
    $installError = $_.Exception.Message
    $rollbackErrors = @()
    $safeToRestoreFiles = $serviceStopConfirmed
    [Console]::Error.WriteLine("Marsh native service installation failed: $installError")

    if ($backupReady -or $serviceCreated) {
    $current = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $current) {
        try {
            if ($current.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                $safeToRestoreFiles = $false
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                $current.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(25))
            }
            $current.Refresh()
            if ($current.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                throw 'Service did not reach STOPPED before rollback.'
            }
            $safeToRestoreFiles = $true
        }
        catch {
            $safeToRestoreFiles = $false
            $rollbackErrors += "Could not confirm service stopped for rollback: $($_.Exception.Message)"
        }
        finally {
            $current.Close()
        }
    }
    }

    if ($serviceCreated) {
        $serviceDeleteConfirmed = $false
        try {
            Invoke-Sc -ScArguments @('delete', $serviceName)
            $deleteDeadline = [DateTime]::UtcNow.AddSeconds(20)
            do {
                $probe = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
                if ($null -eq $probe) {
                    $serviceDeleteConfirmed = $true
                    break
                }
                $probe.Close()
                Start-Sleep -Milliseconds 500
            } while ([DateTime]::UtcNow -lt $deleteDeadline)
            if (-not $serviceDeleteConfirmed) {
                throw 'The incomplete service registration is still present or marked for deletion.'
            }
        }
        catch {
            $rollbackErrors += "Could not confirm removal of the incomplete service registration: $($_.Exception.Message)"
        }
    }

    if ($backupReady -and $safeToRestoreFiles -and $serviceDeleteConfirmed) {
        try {
            Restore-MarshServiceFiles -BackupDirectory $backupDirectory -DestinationDirectory $serviceDirectory -Manifest $manifest
        }
        catch {
            $rollbackErrors += "File restoration failed: $($_.Exception.Message)"
        }
    }
    elseif ($backupReady) {
        $rollbackErrors += 'Files were not restored because the service stop or registration-removal state could not be confirmed.'
    }

    if ($serviceWasPresent -and $serviceWasRunning -and $rollbackErrors.Count -eq 0) {
        try {
            Start-Service -Name $serviceName -ErrorAction Stop
            $restored = Get-Service -Name $serviceName -ErrorAction Stop
            try {
                $restored.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(25))
                $restored.Refresh()
                if ($restored.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
                    throw 'Previous service did not return to RUNNING.'
                }
            }
            finally {
                $restored.Close()
            }
        }
        catch {
            $rollbackErrors += "Previous service could not be restarted: $($_.Exception.Message)"
        }
    }

    if ($rollbackErrors.Count -eq 0 -and $backupReady) {
        Remove-Item -LiteralPath $backupDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
    elseif ($backupReady) {
        [Console]::Error.WriteLine("Rollback backup retained for recovery: $backupDirectory")
    }

    foreach ($rollbackError in $rollbackErrors) {
        [Console]::Error.WriteLine("ROLLBACK ERROR: $rollbackError")
    }
    exit 1
}
