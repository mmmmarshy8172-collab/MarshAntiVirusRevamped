@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "APP_VERSION=0.5.11"
set "NATIVE_BUILD_DIR=C:\MarshBuild"

echo ========================================
echo       MarshAntiVirus Windows Builder
echo              Version %APP_VERSION%
echo ========================================
echo.

call :check_source
if errorlevel 1 goto failed

where node >nul 2>nul
if errorlevel 1 (
  echo ERROR: Install Node.js 22.12 or newer from https://nodejs.org/
  goto failed
)
node -e "process.exit(Number(process.versions.node.split('.')[0]) > 22 || (Number(process.versions.node.split('.')[0]) === 22 && Number(process.versions.node.split('.')[1]) >= 12) ? 0 : 1)"
if errorlevel 1 (
  echo ERROR: Node.js 22.12 or newer is required.
  node --version
  goto failed
)
node -e "const p=require('./package.json'); if(p.version !== '%APP_VERSION%') { console.error('Expected package version %APP_VERSION%, found ' + p.version); process.exit(1); }"
if errorlevel 1 goto failed

set "CMAKE_EXE=cmake"
where cmake >nul 2>nul
if errorlevel 1 (
  if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" (
    set "CMAKE_EXE=%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
  ) else if exist "%ProgramFiles%\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" (
    set "CMAKE_EXE=%ProgramFiles%\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
  ) else (
    echo ERROR: CMake was not found. Install the Visual Studio C++ desktop workload and CMake tools.
    echo Then open a new terminal and run this build again.
    goto failed
  )
)

where powershell.exe >nul 2>nul
if errorlevel 1 (
  echo ERROR: Windows PowerShell is required for rollback tests and installer setup.
  goto failed
)

echo.
echo Running PowerShell service rollback tests...
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "native-service\tests\rollback-service-files.test.ps1"
if errorlevel 1 goto failed

echo.
echo Building Marsh native Windows protection service (x64)...
echo Using short CMake build directory: %NATIVE_BUILD_DIR%
"%CMAKE_EXE%" -S native-service -B "%NATIVE_BUILD_DIR%" -A x64
if errorlevel 1 goto failed
"%CMAKE_EXE%" --build "%NATIVE_BUILD_DIR%" --config Release
if errorlevel 1 goto failed
if not exist "native-service\bin\MarshProtectionService.exe" (
  echo ERROR: Native service build completed without producing its service executable.
  goto failed
)
if not exist "native-service\bin\MarshProtectionClient.exe" (
  echo ERROR: Native service build completed without producing its authenticated client executable.
  goto failed
)

if not exist "engine\trusted-definition-key.pem" (
  echo ERROR: No pinned Ed25519 definition public key is configured.
  echo Create one before building with:
  echo node tools\generate-definition-keys.js "%%USERPROFILE%%\MarshAVSigning"
  echo Keep the private key outside this source folder and back it up securely.
  goto failed
)

call node tools\check-signing-key.js
if errorlevel 1 goto failed

echo.
echo Installing dependencies with the checked-in lockfile when available...
if exist package-lock.json (
  call npm ci --no-audit --no-fund
) else (
  echo No package-lock.json found. Resolving pinned top-level dependencies and generating one now.
  call npm install --no-audit --no-fund
)
if errorlevel 1 goto failed
if not exist package-lock.json (
  echo ERROR: npm did not produce package-lock.json. A reproducible build cannot continue.
  goto failed
)

call :check_source
if errorlevel 1 goto failed
call node tools\check-signing-key.js
if errorlevel 1 goto failed

echo.
echo Auditing installed dependency tree for moderate and higher advisories...
call npm audit --audit-level=moderate
if errorlevel 1 (
  echo ERROR: npm audit found a moderate-or-higher issue or could not reach the registry.
  echo Review the report and do not bypass this check for a public release.
  goto failed
)

echo.
echo Running regression tests...
call npm test
if errorlevel 1 goto failed
call npm run check
if errorlevel 1 goto failed

call :check_source
if errorlevel 1 goto failed
if exist "dist" rmdir /s /q "dist"
if errorlevel 1 goto failed

echo.
echo Building the Windows x64 installer...
call npx electron-builder --win nsis --x64 --publish never
if errorlevel 1 goto failed

if not exist "dist\MarshAntiVirus-Setup-%APP_VERSION%.exe" (
  echo ERROR: electron-builder finished but the expected installer was not found.
  goto failed
)

echo.
echo SUCCESS. Installer created at:
echo %CD%\dist\MarshAntiVirus-Setup-%APP_VERSION%.exe
echo.
echo NOTE: The elevated NSIS installer installs and verifies the native service automatically.
echo       If automatic installation fails, inspect the installer error and Windows Service Control Manager events.
echo NOTE: The native service currently offers read-only status and Authenticode verification.
echo       File scanning and monitoring still run in the desktop process.
echo NOTE: This installer is not Authenticode-signed unless you configure a valid release certificate.
echo NOTE: A passing test suite is not an antivirus detection certification.
echo.
pause
exit /b 0

:check_source
for %%F in ("engine\scanner.js" "engine\defs.js" "engine\archives.js" "engine\pe.js" "engine\authenticode.js" "engine\processSignals.js" "engine\quarantine.js" "engine\electronSafeStorage.js" "app\index.html" "app\bridge.js" "main.js" "preload.js" "test\engine.test.js" "browser-extension\manifest.json" "browser-extension\background.js" "browser-extension\rules.js" "browser-extension\icons\marsh-16.png" "browser-extension\icons\marsh-48.png" "browser-extension\icons\marsh-128.png" "tools\generate-definition-keys.js" "tools\sign-definitions.js" "tools\check-signing-key.js" "tools\check-native-service.js" "engine\nativeServiceClient.js" "native-service\CMakeLists.txt" "native-service\src\service.cpp" "native-service\install-service.bat" "native-service\install-service.ps1" "native-service\rollback-service-files.ps1" "native-service\tests\rollback-service-files.test.ps1" "native-service\uninstall-service.bat" "native-service\test-native-service.ps1" "native-service\remove-service.ps1" "native-service\src\client.cpp" "native-service\src\service-version.rc" "native-service\src\client-version.rc" "build\installer.nsh" "assets\icon.ico" "assets\shield-mark.png" "assets\logo-mark.png") do (
  if not exist %%F (
    echo ERROR: Required source file is missing: %%~F
    echo Check Windows Security Protection History before restoring anything.
    echo Do not disable Microsoft Defender globally.
    exit /b 1
  )
)
exit /b 0

:failed
echo.
echo BUILD FAILED. Read the error above. Warnings alone are not necessarily failures.
echo Do not ignore an npm audit failure or restore quarantined files without checking them.
pause
exit /b 1
