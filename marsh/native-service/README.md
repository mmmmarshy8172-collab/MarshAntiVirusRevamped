# Marsh native protection service (0.5.2 foundation)

This directory contains two native Windows executables:

- `MarshProtectionService.exe`: Windows Service Control Manager host running as `NT AUTHORITY\LocalService`.
- `MarshProtectionClient.exe`: a small authenticated client invoked by the Electron main process.

## Current service commands

The named pipe is `\\.\pipe\MarshAV_IPC`. The protocol is line-oriented UTF-8 and deliberately exposes only:

- `MAV1 STATUS`
- `MAV1 VERIFY_AUTHENTICODE <base64-encoded UTF-8 absolute local path>`

There are no quarantine, delete, process-kill, arbitrary command, definition-update, or file-write operations over this IPC endpoint. The service accepts local interactive users, rejects remote pipe clients, uses a first-instance pipe flag, bounds request and file sizes, and times out incomplete requests. Because it runs as `LocalService`, Authenticode verification is limited to files that this service identity can read; the Electron PowerShell fallback remains available when the native service cannot read a user-protected file.

The separate client authenticates the pipe server before sending requests. It checks the named-pipe server PID against the Service Control Manager's running service PID, compares the registered executable path with the protected Program Files location, checks the actual process image path, and verifies that SCM is configured to run the service as `NT AUTHORITY\LocalService`. The pipe ACL, first-instance binding and remote-client rejection provide additional boundaries. These checks help prevent a same-user process from pre-creating the pipe and impersonating the service; they are not a substitute for signing the released binaries.

## Build

Build from a Windows x64 developer command prompt or a terminal where CMake can discover Visual Studio C++ Build Tools:

```bat
cmake -S native-service -B native-service\build -A x64
cmake --build native-service\build --config Release
```

Expected outputs:

- `native-service\bin\MarshProtectionService.exe`
- `native-service\bin\MarshProtectionClient.exe`

The top-level `build.bat` performs these steps before Electron packaging.

## Install and test

After building and installing the desktop app, open the app's `resources\native-service` folder. Right-click `install-service.bat` and run it as administrator. It copies the service and client to `%ProgramFiles%\MarshAntiVirus\Service`, applies read/execute-only permissions for LocalService and Users, registers the service as LocalService, configures restart recovery, starts it, then verifies it using the SCM-authenticated native client before reporting success.

Then run the included `test-native-service.ps1` in an elevated PowerShell terminal to perform authenticated health and Authenticode smoke tests. Use `uninstall-service.bat` as administrator to remove only the service while keeping the desktop app. A true desktop-app uninstall runs the same protected cleanup script automatically; application updates preserve the service.

## Security boundaries

- This is a read-only native service foundation, not yet the scanning/monitoring engine.
- File scanning, quarantine and best-effort directory monitoring still run in Electron's main process and stop when the app exits.
- Authenticode verification uses `WinVerifyTrust` with cached-chain revocation checking. If required revocation data is not cached, verification can fail closed. A valid signature is not a malware-free verdict; only a thumbprint pinned in a signed Marsh definition bundle can suppress heuristic-only findings.
- The service is not code-signed in this source release. Do not distribute it as a trusted production service until the release binaries are Authenticode-signed and independently reviewed.
- The C++ service has not been compiled or run in this non-Windows build environment. The Windows build and smoke-test scripts are included, but successful Linux-side JavaScript/static tests are not a substitute for those Windows tests.
