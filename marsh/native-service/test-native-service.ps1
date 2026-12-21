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
