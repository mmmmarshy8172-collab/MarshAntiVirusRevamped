# Telemetry parser tests

This is a standalone user-mode test target. It does not build, install, register, or load the minifilter, and it does not connect to the Windows service.

## Build and run on Windows

From a Visual Studio x64 developer PowerShell prompt:

```powershell
$testDir = Join-Path $PWD 'marsh\native-driver\tests'
cmake -S $testDir -B (Join-Path $testDir 'build') -A x64
cmake --build (Join-Path $testDir 'build') --config Release
ctest --test-dir (Join-Path $testDir 'build') -C Release --output-on-failure
```

Expected test executable: `telemetry_parser_tests.exe`.

## Coverage

- Valid v1 record with PID and timestamp.
- Valid record with unavailable PID.
- Every truncated length from 0 through 47 and an oversized record.
- Bad magic, version, header size, total size, and event type.
- Unknown flag bits and nonzero reserved fields.
- PID/validity-flag consistency.
- Zero sequence rejection.

Sequence duplicates, regressions, and gaps are connection-state diagnostics, not single-record parse errors. They belong in the future receiver's per-connection sequence tracker and must be tested there.

## Current status

The parser and test source are committed, but this repository-side change has **not** been compiled or executed in the user's Windows VM yet. A successful test run must be captured before proceeding to receiver implementation. Keep the prototype driver unloaded and keep Windows security controls enabled.
