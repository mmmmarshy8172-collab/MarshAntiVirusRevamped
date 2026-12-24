@echo off
setlocal EnableExtensions

set "POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

if not exist "%POWERSHELL%" (
  echo ERROR: Windows PowerShell could not be found.
  exit /b 1
)

"%POWERSHELL%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0install-service.ps1"
set "RESULT=%ERRORLEVEL%"

if not "%RESULT%"=="0" (
  echo.
  echo ERROR: Marsh native service installation failed.
  pause
)

exit /b %RESULT%
