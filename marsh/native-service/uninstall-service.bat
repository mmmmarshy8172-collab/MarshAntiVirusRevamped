@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "EXPECTED_SOURCE=%ProgramFiles%\MarshAntiVirus\resources\native-service"

powershell -NoProfile -Command "$p=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 1}else{exit 0}"
if errorlevel 1 (
  echo ERROR: Right-click this file and choose Run as administrator.
  exit /b 1
)
for %%I in ("%~dp0.") do set "SCRIPT_DIR=%%~fI"
for %%I in ("%EXPECTED_SOURCE%") do set "EXPECTED_DIR=%%~fI"
if /I not "%SCRIPT_DIR%"=="%EXPECTED_DIR%" (
  echo ERROR: Run this script from the protected Program Files installation.
  exit /b 1
)
if not exist "remove-service.ps1" (
  echo ERROR: remove-service.ps1 is missing.
  exit /b 1
)
powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0remove-service.ps1"
if errorlevel 1 (
  echo ERROR: Native service removal failed. Review the PowerShell error above.
  pause
  exit /b 1
)
echo.
echo Marsh native service was removed. The desktop application remains installed.
echo.
pause
exit /b 0
