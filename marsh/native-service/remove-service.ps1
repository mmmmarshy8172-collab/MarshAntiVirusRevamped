$ErrorActionPreference = 'Stop'
$serviceName = 'MarshProtectionService'
$programFiles = $env:ProgramW6432
if ([string]::IsNullOrWhiteSpace($programFiles)) { $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) }
$expectedSource = [IO.Path]::GetFullPath((Join-Path $programFiles 'MarshAntiVirus\resources\native-service'))
$actualSource = [IO.Path]::GetFullPath((Split-Path -LiteralPath $PSCommandPath -Parent))
$serviceDirectory = Join-Path $programFiles 'MarshAntiVirus\Service'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'

try {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required to remove the Marsh Protection Service.'
    }
    if (-not [string]::Equals($actualSource, $expectedSource, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove the service from an untrusted script location: $actualSource"
    }

    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            & $sc stop $serviceName | Out-Null
            $deadline = [DateTime]::UtcNow.AddSeconds(25)
            do {
                Start-Sleep -Milliseconds 500
                $service.Refresh()
            } while ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped -and [DateTime]::UtcNow -lt $deadline)
        }
        if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            $service.Close()
            throw 'Marsh Protection Service did not reach STOPPED; refusing to remove its executable.'
        }
        $service.Close()

        & $sc delete $serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $remaining = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($null -ne $remaining) {
                $remaining.Close()
                throw "sc.exe delete failed with exit code $LASTEXITCODE."
            }
        }

        $deleteDeadline = [DateTime]::UtcNow.AddSeconds(20)
        do {
            $remaining = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($null -eq $remaining) { break }
            $remaining.Close()
            Start-Sleep -Milliseconds 500
        } while ([DateTime]::UtcNow -lt $deleteDeadline)
        if ($null -ne $remaining) {
            throw 'The service is marked for deletion but is still registered. Close service-management tools or reboot, then retry.'
        }
    }

    if (Test-Path -LiteralPath $serviceDirectory) {
        Remove-Item -LiteralPath $serviceDirectory -Recurse -Force
        if (Test-Path -LiteralPath $serviceDirectory) {
            throw 'The protected service directory remains after removal.'
        }
    }
    Write-Output 'Marsh native service and service binaries removed.'
    exit 0
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
