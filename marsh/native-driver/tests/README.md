# Telemetry parser and receiver-state tests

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

## Scope and limitations

The sequence tracker and bounded queue are user-mode support primitives only. They are not wired to the service, Filter Manager, or the prototype driver. The queue is bounded and thread-safe, but it is not a kernel callback queue and does not establish real-time delivery guarantees. No event is a malware verdict, and missing telemetry never means a file is safe.

Keep the prototype driver unloaded and keep Windows security controls enabled.
