# Native IPC identity fix — 0.5.6

## Observed issue

The native client connected to the named pipe and then returned exit code 12 with `Could not inspect the named-pipe server process.` Both copies of `MarshProtectionClient.exe` had the same SHA-256, ruling out a client-binary mismatch. In the 0.5.5 source, this message was emitted specifically when `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, ...)` failed for the service PID.

## Correction

The client now binds the connected pipe to the SCM service using:

1. `GetNamedPipeServerProcessId` for the connected pipe.
2. `QueryServiceStatusEx` and equality between the pipe server PID and the running service PID.
3. `SERVICE_WIN32_OWN_PROCESS` in both runtime status and service configuration.
4. `QueryServiceConfigW` requiring `NT AUTHORITY\LocalService`.
5. A normalized service binary path exactly matching `%ProgramFiles%\MarshAntiVirus\Service\MarshProtectionService.exe`.

The client no longer opens the LocalService process object. Interactive users' process query access can be restricted by the process DACL, even when SCM and pipe checks establish service identity. The pipe remains restricted to SYSTEM, Administrators and interactive local users; remote clients remain rejected. The service remains read-only. The installer continues to apply read/execute-only ACLs to service binaries for unprivileged principals.

This is not a blanket bypass: the client still rejects a pipe whose server PID does not match the active SCM service PID, a shared-process service, an unexpected service account, or a service configured to run outside the protected Program Files path.

## Version reporting

The service protocol version, CMake project version, package version and Windows VERSIONINFO resources identify as 0.5.6. This also fixes the blank Windows file-version metadata observed on the installed native binaries.

## Validation boundary

The package's JavaScript regression tests (157 checks), JavaScript syntax checks and static native-source/package checks pass. The C++ project must still be rebuilt on Windows. After installing the 0.5.6 app, reinstall the native service from the new Program Files resources and run `test-native-service.ps1` as a standard user and as an administrator. This source update has not been live-tested on your Windows 10 or Windows 11 machines.
