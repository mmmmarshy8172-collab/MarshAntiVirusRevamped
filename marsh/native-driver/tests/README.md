# Telemetry parser, receiver-state, service-receiver, and lifecycle tests

These are standalone user-mode tests. They do not build, install, register, or load the minifilter, and they do not connect to the Windows service.

## Build and run on Windows

Use a short build path to avoid MSBuild's legacy path-length limit. From the `marsh/native-driver` directory in a Visual Studio x64 developer PowerShell prompt:

```powershell
$cmake = 'C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin'
$build = 'C:\mav-tests-build'

& "$cmake\cmake.exe" -S "$PWD\tests" -B $build -A x64
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }

& "$cmake\cmake.exe" --build $build --config Release
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }

& "$cmake\ctest.exe" --test-dir $build -C Release --output-on-failure
if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
```

## Coverage

Parser tests cover:
- Valid v1 record with PID and timestamp.
- Valid record with unavailable PID.
- Every truncated length from 0 through 47 and oversized input.
- Bad magic, version, header size, total size, and event type.
- Unknown flag bits and nonzero reserved fields.
- PID/validity-flag consistency.
- Zero sequence rejection.

Receiver-state tests cover:
- First sequence, in-order sequence, forward gaps, duplicates, regressions, and zero.
- Per-connection reset behavior for reconnect.
- Sequence arithmetic at the unsigned 64-bit boundary.
- Fixed-capacity FIFO behavior, overflow rejection, dropped-event counters, and wraparound.
- Concurrent producer/consumer queue accounting and exactly-once delivery of accepted queue entries.

Service-receiver-core tests cover:
- Exact payload validation through the existing parser.
- Null, truncated, invalid-magic, and invalid-reserved-field records.
- First/in-order/gap/duplicate/regression sequence behavior.
- Duplicate and regressing record rejection.
- Fixed-capacity service queue saturation and observable drops.
- Sequence reset on a new connection while retaining already queued service-owned events.

Service-lifecycle simulation tests cover:
- A test-only fake transport feeding payloads into the real portable receiver core.
- Repeated connect/disconnect cycles and per-connection sequence reset.
- Retention and FIFO draining of accepted events across reconnects.
- Truncated and oversized completion payloads, followed by a valid record.
- Stop while idle/disconnected and stop after a disconnect.
- Stop with queued events, rejection of post-stop delivery, and draining accepted events after stop.
- Receiver counter consistency across repeated connections and malformed completions.

## Scope and limitations

The lifecycle adapter is test-only. It models a small connection state machine and feeds buffers into the portable receiver; it does not exercise Filter Manager, Windows I/O cancellation, actual service threads, handles, startup rollback, or kernel behavior. Passing these tests does not establish real transport shutdown correctness.

The service receiver core is a portable user-mode validation and queueing component. It is not connected to Filter Manager, the Windows service, or the prototype driver. A future transport adapter must validate the Filter Manager transport envelope and pass only the exact 48-byte payload to this core.

The sequence tracker and bounded queues are user-mode support primitives only. The bounded queue is mutex-protected; it is not lock-free, is not a kernel callback queue, and does not establish real-time delivery guarantees. The receiver counters are owned by one receiver thread and require synchronization before cross-thread reads.

No event is a malware verdict, and missing telemetry never means a file is safe. Keep the prototype driver unloaded and keep Windows security controls enabled.
