# Minifilter event-pipeline design (proposal)

**Status: design only. Nothing in this document is implemented by the current driver.**

The current `MarshFsObserver` remains a build-only, observation-only prototype. This document defines a conservative next-stage design without adding kernel code, an install package, or a load procedure.

## Goals

- Keep filesystem callbacks short and predictable.
- Never perform malware scanning, network access, UI work, or arbitrary user-mode waits inside a filesystem callback.
- Treat kernel-to-user-mode telemetry as best-effort, not as a security decision.
- Keep the existing Microsoft Defender protections enabled.
- Make overload, disconnects, and shutdown observable rather than silently claiming complete coverage.

## Non-goals

This stage does not:
- block, delay, pend, rewrite, or complete file operations;
- inspect file contents or decide whether a file is malicious;
- issue commands from user mode into the kernel;
- claim complete filesystem visibility or pre-execution protection;
- replace Defender or provide a production-ready antivirus engine.

## Proposed separation of responsibilities

1. **Minifilter callback layer** — records only a small, fixed-size event for an explicitly registered operation. It does not open files, resolve arbitrary paths, scan bytes, allocate unbounded memory, or wait for user mode.
2. **Bounded kernel queue** — holds a limited number of fixed-size records. Queue capacity is fixed at initialization. If full, the event is dropped and a counter is incremented; filesystem I/O is never held up to preserve telemetry.
3. **Kernel delivery worker** — drains queued records outside the filesystem callback and sends them over a Filter Manager communication port. Delivery must have bounded work and a defined disconnect/shutdown path.
4. **User-mode service** — validates message size, protocol version, operation code, and all fields before recording an event. It treats every message as untrusted input, even though it came from the local driver.
5. **Desktop UI** — displays service-generated status and diagnostic counters. It is not part of the kernel communication path.

This is a telemetry pipeline only. It does not authorize the service to tell the driver to block or alter I/O.

## Event contract

The first protocol revision should use a fixed-size, versioned structure with:
- protocol version and structure size;
- monotonically increasing event sequence number;
- event type from a closed, documented enumeration;
- originating process identifier where available;
- operation timestamp;
- explicitly documented operation flags;
- no raw file contents, arbitrary pointers, kernel addresses, or unbounded strings.

Do not include full paths, command lines, or file contents in the initial protocol. Those fields create privacy, lifetime, and parsing risks and are not necessary to validate basic delivery. Any future file-identity feature requires a separate design and review.

The receiver must reject unknown versions, undersized or oversized messages, invalid enum values, and malformed fields. It must not trust a PID as proof of a process identity; process identifiers can be reused.

## Reliability and backpressure

- Queue memory and record count are bounded.
- Callback code must not wait for a queue slot or for user-mode acknowledgement.
- Queue-full and disconnected-client conditions increment separate diagnostic counters.
- Event delivery is explicitly best-effort; dropped events must be visible in diagnostics.
- No event loss may be represented as a clean scan or a successful security verdict.
- The service must tolerate duplicate, delayed, and out-of-order delivery using sequence numbers and timestamps.

## Shutdown and lifetime requirements

Before any implementation is considered:
- define ownership and lifetime for every queued record and worker object;
- stop accepting new work before teardown;
- close the communication server port before unregistering the filter;
- drain or safely discard queued records using a documented policy;
- ensure no worker can access filter-owned state after unregister begins;
- verify all failure paths release every allocated resource.

Microsoft's minifilter guidance requires the unload callback to close an open communication server port before calling `FltUnregisterFilter`. The current prototype has no communication port or worker, so this requirement is prospective, not a claim about existing code.

## Validation gates

A future implementation must pass, at minimum:
- static analysis and warnings-as-errors builds for supported configurations;
- protocol parser tests with malformed and boundary-sized messages;
- bounded-queue tests for full, empty, and shutdown states;
- user-mode service disconnect/reconnect tests;
- sustained benign file-I/O stress tests with queue saturation;
- resource-lifetime review covering every initialization failure path;
- independent kernel-driver review and compatibility validation in a disposable, recoverable VM.

No runtime driver testing is authorized by this design document. Do not load the current prototype, install its test certificate into trusted roots, or weaken Secure Boot, HVCI/Memory Integrity, Defender, or kernel code-integrity settings.

## Current implementation status

| Capability | Status |
|---|---|
| Pre-create callback registration | Implemented |
| Diagnostic callback counter | Implemented |
| Kernel event queue | Not implemented |
| Communication port | Not implemented |
| User-mode event receiver | Not implemented |
| Content inspection or malware verdicts | Not implemented |
| Blocking or quarantine | Not implemented |
| Installable INF/catalog and production signing | Not implemented |

## Microsoft references

- [Loading and unloading a minifilter](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/loading-and-unloading)
- [Unregistering the minifilter](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/unregistering-the-minifilter)
- [Writing pre-operation callback routines](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/writing-preoperation-callback-routines)
