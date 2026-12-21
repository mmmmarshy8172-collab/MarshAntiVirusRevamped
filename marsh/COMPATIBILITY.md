# MarshAntiVirus 0.5.2 — Windows compatibility targets

## Target devices

| Target | User-reported configuration | Release target |
|---|---|---|
| Desktop | Windows 10 Home 22H2, build 19045.7943 | x64 |
| Laptop | Windows 11 Home 26H2, build 26300.10251 | x64 |

These builds are compatibility targets supplied for development. They have not yet been smoke-tested with the native C++ service in this release environment.

## Requirements

- Windows 10 22H2 x64 or Windows 11 x64.
- Node.js 22.12+ for building the Electron application.
- CMake 3.21+.
- Visual Studio 2022 or newer with Desktop development with C++, MSVC x64 tools and a Windows SDK.
- Administrator approval to install/uninstall the native service.

The service is designed to run as `NT AUTHORITY\LocalService`. The desktop application remains `asInvoker`. The service's named pipe is local-only and read-only. The scanner and best-effort monitoring remain in Electron until a later release moves them into the service.

## Windows 10 support note

Windows 10 Home/Pro 22H2 standard support ended October 14, 2025. Users should check Microsoft Windows Update for Extended Security Updates eligibility/enrollment or move to a supported Windows release. Marsh does not replace Windows security updates.

## Required device validation

On each physical device:

1. Build and install the desktop application.
2. Install the service using the included elevated script.
3. Confirm Tools → Native protection service reports Running.
4. Run `test-native-service.ps1` and retain its output.
5. Verify Authenticode on a known Microsoft-signed system binary; inspect status and thumbprint. A cached revocation miss may conservatively produce NotTrusted.
6. Stop/start the service and reboot to validate automatic startup/recovery.
7. Uninstall the service and verify the dashboard reports it unavailable and uses the labelled PowerShell fallback.

No service binary or installer in this source release is code-signed. No kernel driver is included.


## Machine-wide installation requirement

The 0.5.2 installer is configured for a fixed machine-wide installation under `%ProgramFiles%\MarshAntiVirus`. This is required by the separate native-service installer: it will only copy service/client binaries from `%ProgramFiles%\MarshAntiVirus\resources\native-service`, not from Downloads, Desktop, or a user-selected writable directory. The installer requests Windows elevation.

The machine-wide NSIS uninstaller stops and removes the service on a true application uninstall. The hook is guarded by electron-builder's update-state variable so an application upgrade does not remove the service. The service binaries remain separate under `%ProgramFiles%\MarshAntiVirus\Service`.
