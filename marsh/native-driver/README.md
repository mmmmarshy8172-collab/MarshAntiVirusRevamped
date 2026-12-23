# Marsh file-system observer prototype

**Status: buildable source prototype only — not packaged for installation, not production-signed, and not approved to load.**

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
Set-Location .\marsh\native-driver
.\build-driver.ps1 -Configuration Debug
```

Expected output:

`marsh\native-driver\bin\Debug\MarshFsObserver.sys`

A successful compile or local test-signing step is not approval to load the
driver. The local WDK test certificate observed during development is
self-signed and is not trusted by the machine's certificate chain. It is not a
production driver signature.

## Packaging gate — intentionally blocked

There is no installable driver package yet. The build currently produces a
`.sys` file only; it does not produce an INF or catalog.

A minifilter INF must define a default instance and its altitude. Microsoft
requires a unique altitude allocation for a new minifilter. Marsh does not
have an assigned altitude, so this repository deliberately does **not** invent
one or provide an installable INF. Do not copy an altitude from another
vendor. Once an official altitude is assigned, the INF can be authored and
validated, then Inf2Cat can generate the catalog for the target OS
environments.

The remaining release gates include:

- Microsoft-assigned minifilter altitude and reviewed INF configuration.
- Catalog generation and an appropriate trusted production signing path.
- Independent kernel-driver code review and static analysis.
- Driver Verifier and compatibility testing in a disposable, recoverable VM.
- HVCI/Memory Integrity compatibility validation.
- Documented install, rollback, and recovery procedures, reviewed before any
  deployment.

Do not manually register or load this prototype. Do not disable Microsoft
Defender, Secure Boot, Memory Integrity/HVCI, or kernel code-integrity
enforcement to get it running. Never test an experimental kernel driver on a
primary computer.

## Known implementation review

The unload callback now calls `FltUnregisterFilter` and clears the global
filter handle, following Microsoft's minifilter unload guidance. This source
change still needs a fresh WDK build and review; it has not been runtime-tested.
