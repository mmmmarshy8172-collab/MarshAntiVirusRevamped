$ErrorActionPreference = 'Stop'
$client = Join-Path $env:ProgramFiles 'MarshAntiVirus\Service\MarshProtectionClient.exe'
if (-not (Test-Path -LiteralPath $client -PathType Leaf)) {
  throw "Authenticated native client not found: $client. Install the Marsh service first."
}
$service = Get-Service -Name 'MarshProtectionService' -ErrorAction Stop
if ($service.Status -ne 'Running') { throw "Service is not running: $($service.Status)" }

$healthRaw = & $client --status
if ($LASTEXITCODE -ne 0) { throw "Authenticated service health request failed (exit $LASTEXITCODE)." }
$health = $healthRaw | ConvertFrom-Json
if (-not $health.ok -or $health.state -ne 'running') { throw 'Service health handshake failed.' }
Write-Host "PASS: SCM-authenticated service status ($($health.version))" -ForegroundColor Green

# Verify the service DACL does not grant ordinary authenticated users control rights.
$aclRaw = & (Join-Path $env:SystemRoot 'System32\sc.exe') sdshow 'MarshProtectionService'
if ($LASTEXITCODE -ne 0) { throw 'Could not read Marsh service security descriptor.' }
$sddl = $aclRaw | Where-Object { $_ -match '^\s*D:' } | Select-Object -First 1
if ([string]::IsNullOrWhiteSpace($sddl)) { throw 'Marsh service DACL was not returned by SCM.' }
$descriptor = New-Object System.Security.AccessControl.CommonSecurityDescriptor($false, $false, $sddl.Trim())
$userAces = @($descriptor.DiscretionaryAcl | Where-Object { $_ -is [System.Security.AccessControl.CommonAce] -and $_.SecurityIdentifier.Value -eq 'S-1-5-11' -and $_.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessAllowed })
if ($userAces.Count -ne 1) { throw 'Expected exactly one read-only Authenticated Users service ACE.' }
$userMask = [int]$userAces[0].AccessMask
$requiredQueryMask = 0x20005 # READ_CONTROL | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS
$forbiddenControlMask = 0x000F0032 # DELETE, WRITE_DAC, WRITE_OWNER, CHANGE_CONFIG, START, STOP
if (($userMask -band $requiredQueryMask) -ne $requiredQueryMask -or ($userMask -band $forbiddenControlMask) -ne 0) {
  throw ('Marsh service DACL is not read-only for standard users (mask 0x{0:X}).' -f $userMask)
}
Write-Host 'PASS: standard users can query Marsh but cannot start, stop, reconfigure, or delete its service' -ForegroundColor Green

$systemExe = Join-Path $env:WINDIR 'System32\notepad.exe'
$signatureRaw = & $client --verify-authenticode $systemExe
if ($LASTEXITCODE -ne 0) { throw "Authenticated WinVerifyTrust request failed (exit $LASTEXITCODE)." }
$signature = $signatureRaw | ConvertFrom-Json
if (-not $signature.ok -or $signature.method -ne 'WinVerifyTrust') { throw 'WinVerifyTrust endpoint did not return structured evidence.' }
Write-Host "PASS: WinVerifyTrust endpoint ($($signature.status), trust status $($signature.trustStatus))" -ForegroundColor Green
if (-not $signature.thumbprint) { Write-Warning 'Signer thumbprint was not extracted. Do not use publisher allowlisting until this is resolved.' }

$invalidPath = Join-Path $env:WINDIR 'System32\Marsh-No-Such-File.exe'
$invalidRaw = & $client --verify-authenticode $invalidPath
if ($LASTEXITCODE -ne 0) { throw "Invalid-path verification transport failed (exit $LASTEXITCODE)." }
$invalid = $invalidRaw | ConvertFrom-Json
if ($invalid.ok -or $invalid.errorCode -ne 'INVALID_FILE') { throw 'Invalid file path was not rejected.' }
Write-Host 'PASS: invalid file path is rejected' -ForegroundColor Green

Write-Host 'Native service smoke tests completed. Trust status can vary with the machine certificate/revocation cache; inspect trustStatus and keep failed/unknown trust results non-trusted.' -ForegroundColor Cyan
