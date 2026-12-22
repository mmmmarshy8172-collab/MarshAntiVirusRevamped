# Marsh file-system observer prototype

**Status: source scaffold only — not yet built, packaged, signed, installed, or loaded.**

This is a separate WDK kernel-mode project. It does not change the existing
user-mode native service, its named-pipe protocol, the Electron scanner, or the
installer.

## First-stage behavior

- Registers a Filter Manager minifilter.
- Registers a pre-create callback only.
- Counts create notifications with an interlocked counter.
- Emits one debugger message per 256 callbacks; messages contain no paths or
  file contents.
- Returns `FLT_PREOP_SUCCESS_NO_CALLBACK` without changing the I/O request.
- Does not block, pend, rewrite, delete, quarantine, or open files.
- Does not create worker threads, queues, communication ports, or persistent
  state.

This is a narrow callback smoke-test scaffold, not a complete event pipeline,
scanner, malware detector, or system-wide protection claim. The counter is
diagnostic only and is not currently exposed to the desktop application.

## Build-only instructions

Use an x64 Windows VM with the matching Windows SDK/WDK and Visual Studio C++
tools installed:

```powershell
$project = Join-Path $PWD "marsh\native-driver\MarshFsObserver.vcxproj"
msbuild $project /m /p:Configuration=Debug /p:Platform=x64
```

Expected output, if the WDK project toolset resolves correctly:

`marsh\native-driver\bin\Debug\MarshFsObserver.sys`

A successful source compile is not approval to load the driver. This initial
project intentionally has no INF, service registration, altitude, installer,
or load script. Do not manually register or load it.

## Not included yet

- INF package and minifilter instance configuration.
- Microsoft-assigned altitude.
- User-mode communication port or event queue.
- File identity/path telemetry or coverage accounting.
- Installer, signing, deployment, or automatic startup.
- Driver Verifier, stress, HVCI, compatibility, or unload testing.

Those are separate design and review gates. In particular, no altitude will
be guessed or copied from another product. Keep Microsoft Defender, Secure
Boot, Memory Integrity/HVCI, and kernel code-integrity enforcement enabled.
Only use a disposable VM with a recoverable snapshot for any future driver
testing. Never test an experimental kernel driver on a primary computer.
