# Native Windows roadmap — 0.5.2 foundation

## Delivered in source (not yet Windows-validated)

### MarshProtectionService

- C++17 Windows Service Control Manager executable.
- Intended service account: `NT AUTHORITY\LocalService`.
- Named pipe: `\\.\pipe\MarshAV_IPC`.
- Pipe access: SYSTEM, local Administrators and local interactive users; remote clients rejected.
- First-instance pipe binding prevents a process from pre-creating the same pipe name before the service.
- Read-only protocol commands: `MAV1 STATUS` and `MAV1 VERIFY_AUTHENTICODE <base64-path>`.
- Request/response/file-size limits and bounded I/O waits. Pipe creation failures are reported as nonzero service exits so configured SCM recovery actions can restart the service. Authenticode verification holds a stable read-only file handle, rejects final reparse points, and resolves the final local path from that handle before WinVerifyTrust and signer-evidence extraction to reduce path-swap risk.
- Authenticode uses `WinVerifyTrust`, cached chain revocation data, no network revocation fetch, and embedded signer thumbprint extraction. Since the service runs as `LocalService`, it can verify only files readable by that identity; the desktop retains a clearly labelled PowerShell fallback for files protected by user-profile ACLs.

### MarshProtectionClient

- Separate C++ client invoked by Electron using `execFile` with an argument array and no shell.
- Calls `GetNamedPipeServerProcessId`.
- Confirms SCM service state and PID.
- Confirms registered service binary path and actual process image path match `%ProgramFiles%\MarshAntiVirus\Service\MarshProtectionService.exe`.
- Confirms the Service Control Manager configuration specifies the expected `NT AUTHORITY\LocalService` account.
- Only after verification does it send status/signature-verification requests.

### Electron integration

- `native-service:status` is explicitly allowlisted in preload and handled in the main process.
- Tools page shows the actual service state and gives installation instructions.
- Authenticode module prefers authenticated native WinVerifyTrust when available; otherwise it labels and uses the existing PowerShell fallback.
- A native signature marked Valid is not a clean verdict; trusted publisher matching still requires a publisher thumbprint in the signed definition bundle.

## Build and install

Build from the `marsh` directory on Windows x64 with Visual Studio C++ tools and CMake 3.21+:

```bat
cmake -S native-service -B native-service\build -A x64
cmake --build native-service\build --config Release
```

Then build the full installer using `build.bat`. The service is installed separately, with administrator consent, by running `resources\native-service\install-service.bat` as administrator. Run `test-native-service.ps1` to test status and Authenticode operations. Use the paired uninstall script to remove the service.

## Current limitation

**0.5.2 does not move scanning or real-time monitoring into the native service.** Those operations are still in the Electron main process. The native service currently adds a Windows service foundation and native signature-verification endpoint only. Do not claim continuous protection after closing the dashboard.

## Next native milestones

1. Compile and smoke-test service/client on Windows 10 22H2 and Windows 11 26H2.
2. Add service-side signed-definition loading with machine-protected state and atomic update semantics.
3. Move read-only file hashing and bounded scanning into the service; retain a strict IPC contract and progress/cancellation flow.
4. Add native file monitoring using `ReadDirectoryChangesW` plus an ETW consumer, including event loss and restart handling.
5. Add process persistence monitoring and an AMSI provider only after threat model and compatibility tests.
6. Develop minifilter only after the user-mode service has measured detection and performance characteristics; require driver signing and extensive isolated VM/HLK testing.
