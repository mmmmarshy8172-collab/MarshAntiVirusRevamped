# Marsh native protection service (0.5.11)

This directory contains two native Windows executables:

- `MarshProtectionService.exe`: Windows Service Control Manager host running as `NT AUTHORITY\LocalService`.
- `MarshProtectionClient.exe`: a small authenticated client invoked by the Electron main process.

## Current service commands

The named pipe is `\\.\pipe\MarshAV_IPC`. The protocol is line-oriented UTF-8 and deliberately exposes only:

- `MAV1 STATUS`
- `MAV1 VERIFY_AUTHENTICODE <base64-encoded UTF-8 absolute local path>`

There are no quarantine, delete, process-kill, arbitrary command, definition-update, or file-write operations over this IPC endpoint. The service accepts local interactive users, rejects remote pipe clients, uses a first-instance pipe flag, bounds request and file sizes, and times out incomplete requests. Because it runs as `LocalService`, Authenticode verification is limited to files that this service identity can read; the Electron PowerShell fallback remains available when the native service cannot read a user-protected file.

During installation, the Service Control Manager DACL grants full service control only to SYSTEM and Administrators. Authenticated users receive read-only query rights needed by the desktop client; they cannot start, stop, reconfigure, or delete the service through SCM. The installed service files are also protected by Program Files ACLs. This is a useful barrier against ordinary unelevated processes, not protection against an administrator-level attacker, kernel compromise, offline disk modification, or firmware compromise.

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

## End-user installation (no developer tools required)

The distributed Windows x64 installer contains the Electron application (including its embedded Node.js runtime), the compiled native service and client, and the service setup scripts. The target PC does **not** need Node.js, npm, CMake, Visual Studio, or the Visual C++ Redistributable installed separately. The native service is built with the MSVC runtime linked statically; Windows PowerShell is a built-in Windows component used only by the elevated setup step.

Run the normal MarshAntiVirus installer and approve its Windows administrator prompt. Setup checks that every required native file is present, copies the service and client to `%ProgramFiles%\\MarshAntiVirus\\Service`, applies protected permissions, registers the service as `NT AUTHORITY\\LocalService`, configures restart recovery, starts it, and verifies it using the authenticated native client. Setup stops with an error instead of reporting a complete installation if this required service setup or health check fails.

On upgrades, the installer keeps the existing Service Control Manager registration and configuration, verifies SHA-256 backups of the previous service/client executables, then replaces the files and performs the authenticated health check. If an upgrade fails, it stops the replacement, verifies and restores the previous files, and restarts the service only if it was running before the upgrade. First-time installation failures remove the incomplete service registration. If rollback cannot be completed safely, the backup directory is retained under `%ProgramFiles%\\MarshAntiVirus\\Service` for administrator recovery; do not delete it until the service state has been reviewed.

Developers can run `tests\\rollback-service-files.test.ps1` with Windows PowerShell to test backup integrity, restoration, tamper rejection and path validation.

For diagnostics only, an administrator can run `test-native-service.ps1` from the installed `resources\\native-service` folder. The standalone `install-service.bat` is a recovery/maintenance tool, not a normal installation step. A true desktop-app uninstall removes the service automatically; application updates preserve it.

## Developer build prerequisites

The source-build scripts require Node.js 22.12+, npm, CMake, and the Visual Studio C++ x64 toolchain. These are build-machine tools only; they are not prerequisites for someone installing the finished application. GitHub Actions supplies these tools to compile and package the release installer.

## 0.5.11 platform posture reporting

The desktop Protection page now displays a read-only assessment of Windows version, Secure Boot, TPM, VBS, Credential Guard, HVCI, kernel-mode stack protection, Secure Launch, SMM firmware measurement, hypervisor-enforced paging translation, vulnerable-driver blocklist policy, Defender real-time/behavior/network/PUA/cloud/Tamper Protection, Attack Surface Reduction rule modes, and Controlled Folder Access. Unknown results remain unknown; Marsh does not change these settings. The vulnerable-driver blocklist is reported independently and is never inferred from HVCI.

This assessment does not mean Marsh has kernel enforcement. The current package still has no Marsh file-system minifilter driver, ELAM driver, or PPL registration. See [KERNEL-SECURITY-ROADMAP.md](../KERNEL-SECURITY-ROADMAP.md) for the staged design and signing/testing gates.

## Security boundaries

- This is a read-only native service foundation, not yet the scanning/monitoring engine.
- File scanning, quarantine and best-effort directory monitoring still run in Electron's main process and stop when the app exits.
- Authenticode verification uses `WinVerifyTrust` with cached-chain revocation checking. If required revocation data is not cached, verification can fail closed. A valid signature is not a malware-free verdict; only a thumbprint pinned in a signed Marsh definition bundle can suppress heuristic-only findings.
- The service is not code-signed in this source release. Do not distribute it as a trusted production service until the release binaries are Authenticode-signed and independently reviewed.
- The C++ service has not been compiled or run in this non-Windows build environment. The Windows build and smoke-test scripts are included, but successful Linux-side JavaScript/static tests are not a substitute for those Windows tests.
