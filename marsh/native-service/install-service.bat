@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "SERVICE_NAME=MarshProtectionService"
set "DEST=%ProgramFiles%\MarshAntiVirus\Service"
set "EXPECTED_SOURCE=%ProgramFiles%\MarshAntiVirus\resources\native-service"

echo ========================================
echo   Install Marsh Native Protection Service
echo ========================================
echo.

powershell -NoProfile -Command "$p=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 1}else{exit 0}"
if errorlevel 1 (
  echo ERROR: Right-click this file and choose Run as administrator.
  exit /b 1
)

for %%I in ("%~dp0.") do set "SCRIPT_DIR=%%~fI"
for %%I in ("%EXPECTED_SOURCE%") do set "EXPECTED_DIR=%%~fI"
if /I not "%SCRIPT_DIR%"=="%EXPECTED_DIR%" (
  echo ERROR: The service installer must run from the protected Program Files installation.
  echo Expected: "%EXPECTED_DIR%"
  echo Actual:   "%SCRIPT_DIR%"
  echo Reinstall MarshAntiVirus using its machine-wide installer first.
  exit /b 1
)

if not exist "MarshProtectionService.exe" (
  echo ERROR: MarshProtectionService.exe is missing beside this script.
  exit /b 1
)
if not exist "MarshProtectionClient.exe" (
  echo ERROR: MarshProtectionClient.exe is missing beside this script.
  exit /b 1
)

if not exist "%DEST%" mkdir "%DEST%"
if errorlevel 1 goto failed

rem Keep service executables writable only by SYSTEM and local administrators.
icacls "%DEST%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-19:(OI)(CI)RX" "*S-1-5-32-545:(OI)(CI)RX" >nul
if errorlevel 1 goto failed

sc.exe query "%SERVICE_NAME%" >nul 2>nul
if not errorlevel 1 (
  echo Stopping existing Marsh service...
  call :stop_existing
  if errorlevel 1 goto failed
)

copy /y "MarshProtectionService.exe" "%DEST%\MarshProtectionService.exe" >nul
if errorlevel 1 goto failed
copy /y "MarshProtectionClient.exe" "%DEST%\MarshProtectionClient.exe" >nul
if errorlevel 1 goto failed

sc.exe create "%SERVICE_NAME%" binPath= "\"%DEST%\MarshProtectionService.exe\"" start= auto obj= "NT AUTHORITY\LocalService" DisplayName= "Marsh Protection Service"
if errorlevel 1 goto failed
sc.exe description "%SERVICE_NAME%" "MarshAntiVirus read-only native verification and service IPC component"
if errorlevel 1 goto failed
sc.exe failure "%SERVICE_NAME%" reset= 86400 actions= restart/5000/restart/15000/restart/60000
if errorlevel 1 goto failed
sc.exe failureflag "%SERVICE_NAME%" 1
if errorlevel 1 goto failed
sc.exe start "%SERVICE_NAME%"
if errorlevel 1 goto failed

set "SERVICE_RUNNING="
set "MAV_CLIENT=%DEST%\MarshProtectionClient.exe"
for /l %%N in (1,1,15) do (
  powershell -NoProfile -Command "$r=& $env:MAV_CLIENT --status; if($LASTEXITCODE -ne 0){exit 1}; try{$o=$r|ConvertFrom-Json; if($o.ok -and $o.state -eq 'running'){exit 0}}catch{}; exit 1" >nul 2>nul
  if not errorlevel 1 set "SERVICE_RUNNING=1"
  if defined SERVICE_RUNNING goto service_started
  timeout /t 1 /nobreak >nul
)
:service_started
if not defined SERVICE_RUNNING (
  echo ERROR: Service did not pass its authenticated status handshake.
  sc.exe query "%SERVICE_NAME%"
  goto failed
)

echo.
echo SUCCESS: Marsh Protection Service was installed and started.
echo The service runs as NT AUTHORITY\LocalService, not LocalSystem.
echo Its pipe accepts local interactive clients and exposes read-only commands.
echo Restart MarshAntiVirus and check Tools - Native Protection Service.
echo.
pause
exit /b 0

:stop_existing
sc.exe stop "%SERVICE_NAME%" >nul 2>nul
set "SERVICE_STOPPED="
for /l %%N in (1,1,15) do (
  sc.exe query "%SERVICE_NAME%" | findstr /I /C:"STOPPED" >nul
  if not errorlevel 1 set "SERVICE_STOPPED=1"
  if defined SERVICE_STOPPED goto existing_service_stopped
  timeout /t 1 /nobreak >nul
)
if not defined SERVICE_STOPPED (
  echo ERROR: Existing service did not stop cleanly; refusing to overwrite its files.
  sc.exe query "%SERVICE_NAME%"
  exit /b 1
)
:existing_service_stopped
sc.exe delete "%SERVICE_NAME%" >nul 2>nul
if errorlevel 1 exit /b 1
set "SERVICE_DELETED="
for /l %%N in (1,1,15) do (
  sc.exe query "%SERVICE_NAME%" >nul 2>nul
  if errorlevel 1 set "SERVICE_DELETED=1"
  if defined SERVICE_DELETED goto existing_service_deleted
  timeout /t 1 /nobreak >nul
)
if not defined SERVICE_DELETED (
  echo ERROR: Existing service is still registered or marked for deletion.
  exit /b 1
)
:existing_service_deleted
exit /b 0

:failed
echo.
echo ERROR: Service installation failed. Review the sc.exe output above.
echo The desktop scanner remains separate; do not treat the service as active.
pause
exit /b 1
