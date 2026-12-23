# Native service startup, shutdown, and failure-path review

**Status: source review plus a narrowly scoped service-source change. Windows build and runtime validation are pending. No installer, client, or driver behavior is changed.**
**Scope:** current `marsh/native-service/src/service.cpp` and `install-service.ps1` on branch `review/cloudflare-browser-updater`.
**Decision:** the first readiness/status-race correction has been committed to the service source; do not deploy it until the Windows build and validation gates below pass. This does not authorize driver loading or a Filter Manager port.

## 1. Confirmed service model

- The SCM service name is `MarshProtectionService`.
- The installer registers it as `NT AUTHORITY\\LocalService`.
- The service is a single-process Win32 service.
- Its current IPC is a one-request/one-response named pipe, `\\\\.\\pipe\\MarshAV_IPC`.
- Supported requests remain `MAV1 STATUS` and `MAV1 VERIFY_AUTHENTICODE`.
- The pipe is created with overlapped I/O, first-instance enforcement, and remote-client rejection.
- The pipe DACL grants SYSTEM, Administrators, and interactive users access. This is an existing client endpoint policy, not a suitable model for a future kernel telemetry port.
- The installer configures SCM restart recovery and verifies service status through the existing client.
- The installer does not configure a dedicated service SID. The reported VM result `SERVICE_SID_TYPE: NONE` is consistent with that source finding.

## 2. Startup behavior

### Finding: RUNNING is reported before the pipe server is ready

`ServiceMain` currently creates the stop event, sets `g_stopping` to false, reports `SERVICE_RUNNING`, and only then calls `PipeServer()`. The pipe server creates its security descriptor and first named-pipe instance inside that call.

Consequences:

- SCM can briefly report RUNNING before the endpoint is listening.
- If security-descriptor creation or the first pipe creation fails, the service can transition from RUNNING directly to STOPPED.
- A client racing startup may observe a running service whose pipe is not yet available.

Recommended review action: introduce an explicit startup-readiness boundary so the service reports RUNNING only after the first pipe instance has been created and is ready to accept a client. Keep startup failure reporting distinct from normal stop. Do not change this without a small, testable service-lifecycle design and Windows build/smoke test.

### Finding: handler registration failure has no explicit service status report

If `RegisterServiceCtrlHandlerW` fails, `ServiceMain` returns immediately. The SCM will observe that the service process exits, but the source does not report a detailed service status through a valid status handle (none exists).

Recommended review action: preserve the process exit code and add bounded diagnostic reporting through a supported channel if needed; do not attempt `SetServiceStatus` without a valid handle.

## 2A. First corrective source change (Windows validation pending)

Committed separately in `marsh/native-service/src/service.cpp`:

- The service no longer reports `SERVICE_RUNNING` in `ServiceMain` before the pipe server has created its first pipe instance.
- The first `SERVICE_RUNNING` report now occurs after `CreateNamedPipeW` and creation of the connect event have both succeeded, before the first `ConnectNamedPipe` call. At this point the first instance is available for a local client to connect.
- A mutex now serializes updates and notifications of the shared `SERVICE_STATUS` structure from the service-main path and the control handler.
- STOP/SHUTDOWN status updates reset the stop-pending checkpoint to 1.

This is a limited correction, not a complete lifecycle proof. It has **not** yet been compiled or run on Windows in this commit. The control-handler synchronization, startup/stop race behavior, and pipe readiness semantics must be validated with the matrix below. If the build or tests reveal an issue, revise or revert this change before deployment.

## 3. Shutdown and I/O behavior

### Existing strengths

- STOP and SHUTDOWN set the atomic stopping flag.
- The handler reports STOP_PENDING, disables further accepted controls, and signals the stop event.
- The handler calls `CancelIoEx` on the currently tracked pipe handle.
- Pipe connect and read/write operations use overlapped I/O and wait on the stop event.
- Pending operations are cancelled and their event objects are waited before the stack-owned OVERLAPPED/event resources are released.
- The pipe server clears the shared active-pipe handle before closing the pipe.
- The service closes the stop event after the pipe-server routine returns.

### Items requiring targeted Windows validation

1. Verify all `ConnectNamedPipe`, `ReadFile`, and `WriteFile` completion/cancellation paths on supported Windows versions, including cancellation racing normal completion.
2. Verify the service always reaches STOPPED within a documented upper bound when idle, while a client is connecting, while reading a partial request, and while writing a response.
3. Verify no OVERLAPPED structure, event handle, pipe handle, or buffer is released before its operation has completed.
4. Verify repeated STOP/SHUTDOWN delivery does not cause invalid-handle use or inconsistent status.
5. Verify unexpected pipe errors cause the intended service recovery behavior and do not spin or flood logs.

The current code waits for cancellation completion with an infinite wait after `CancelIoEx`. That pattern must be validated against the actual operation lifetime and Windows API contract; this review does not certify it as bounded.

## 4. Shared state and status reporting

The service control handler and service-main thread both access the global service status structure. `ServiceControl` updates STOP_PENDING while `ReportStatus` writes service state from the service-main path. There is no explicit synchronization around the shared `g_status` structure or calls to `SetServiceStatus`.

Recommended review action: define a single status-reporting ownership model or add narrowly scoped synchronization so state fields and status notifications cannot race. Ensure the lock is never held while waiting for pipe I/O or thread termination. Add tests or a Windows harness for STOP arriving during startup and during endpoint operation.

The active-pipe handle is separately protected by `g_pipeMutex`; retain that ownership discipline and do not expose the handle to other subsystems.

## 5. Error visibility and recovery

- A named-pipe creation failure exits `PipeServer` with an error, after which `ServiceMain` reports STOPPED with that code.
- Some connect, read, and write failures are treated as a client disconnect and the server loop retries without exposing a categorized counter or diagnostic.
- The installer configures SCM restart recovery (restart after 5, 15, and 60 seconds). This is a useful outer recovery mechanism, but it does not replace bounded internal lifecycle handling or diagnostics.
- There is no structured service event log for startup phase, endpoint readiness, disconnect reason, or shutdown duration in the reviewed source.

Recommended review action: define a small bounded set of internal error categories and counters/log events. Do not log raw request data, paths, or untrusted client strings. Do not add a general-purpose command or privileged file operation.

## 6. Installer behavior and rollback review

The installer:

- Requires an elevated administrator context and checks the expected packaged source directory.
- Checks service/client file versions before copying.
- Applies Program Files directory and executable ACLs.
- Stops and deletes an existing service before recreating it.
- Registers the service disabled, applies a restrictive SCM DACL, configures automatic start and recovery, then starts and health-checks it.

Review concerns before any installer change:

- The replacement flow deletes the prior service registration before the new registration and health check succeed. A failed reinstall can leave the service absent or partially installed.
- The script applies filesystem ACLs before service registration. If a later step fails, it does not restore the previous service configuration or permissions.
- The catch block reports the failure but does not perform a transactional rollback.
- The service SID setting must not be slipped into this installer as an unreviewed one-line change. It requires a selected SID policy, token verification, port DACL design, upgrade behavior, rollback behavior, and compatibility tests.

Recommended review action: design an idempotent upgrade/rollback sequence separately. Preserve the currently working installation unless a reviewed installer package and recovery procedure are ready.

## 7. Required test matrix before changing service lifecycle code

Use a disposable Windows test environment with normal Windows security settings. Keep the prototype minifilter unloaded and Microsoft Defender enabled.

| Scenario | Required observation |
|---|---|
| Clean start | RUNNING is reported only after the existing pipe is ready |
| Pipe already owned / first-instance failure | Startup fails clearly; no false healthy state |
| Stop while idle | STOPPED within the documented bound |
| Stop during client connect | Pending connect completes/cancels safely |
| Stop during partial request | No hang; no use-after-close |
| Stop during response write | No hang; no use-after-close |
| Client disconnect / malformed request | Server recovers for next client |
| Pipe creation failure | Error is surfaced and SCM recovery behaves as intended |
| Repeated start/stop | No leaked handles, threads, or stale state |
| Existing STATUS smoke test | Response contract remains unchanged |
| Existing Authenticode smoke test | Read-only verification behavior remains unchanged |
| Installer failure at each stage | Prior working installation is preserved or a documented recovery path works |

The portable parser, receiver, and fake lifecycle tests do not cover these Windows service APIs or the SCM lifecycle.

## 8. Explicit non-goals

This review does not implement or claim:

- a Filter Manager communication port;
- a service SID or telemetry-port DACL;
- kernel-to-service event delivery;
- file-content inspection or malware verdicts;
- pre-execution blocking, quarantine, or ransomware prevention;
- complete real-time protection or a Microsoft Defender replacement.

## 9. Recommended order of work

1. Add a Windows-only service lifecycle test harness or focused test executable that can exercise startup readiness and stop behavior without loading a driver.
2. Resolve status-reporting ownership and the RUNNING-before-ready issue in a separately reviewed code change.
3. Add bounded, non-sensitive diagnostics for startup, pipe readiness, disconnects, and shutdown.
4. Test the full matrix above and rerun existing status and Authenticode smoke tests.
5. Separately review installer upgrade/rollback behavior.
6. Only after the service identity, actual token, endpoint DACL, and Filter Manager API lifecycle are independently reviewed should a driver telemetry adapter be considered.

**Current decision:** static review only. No runtime service configuration has been changed. No driver communication is enabled.
