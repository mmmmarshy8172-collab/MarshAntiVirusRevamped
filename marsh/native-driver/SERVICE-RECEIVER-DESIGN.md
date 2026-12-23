# Service-side telemetry receiver design

**Status: design only. No service, client, or driver behavior is changed by this document.**  
**Scope:** future receipt of the fixed 48-byte MFEV v1 observation record defined in `PROTOCOL-v1.md`.

This design is deliberately separate from the existing `MarshAV_IPC` named pipe. It does not add a command path, scanning, enforcement, file access, or a security verdict.

## 1. Current source facts and constraints

The current service source and project configuration establish the following:

- `MarshProtectionService` is a dedicated Windows service process and the README documents its configured account as `NT AUTHORITY\\LocalService`.
- `MarshAV_IPC` is a one-request/one-response byte-mode named pipe. Its current commands are `MAV1 STATUS` and `MAV1 VERIFY_AUTHENTICODE`.
- The current service has no Filter Manager connection, telemetry receiver, event queue, or telemetry counters.
- The service already uses C++17, MSVC warnings-as-errors, and statically linked MSVC runtime settings.
- `telemetry_parser.h` strictly parses the exact 48-byte v1 record.
- `telemetry_receiver_state.h` provides a per-connection sequence tracker and a fixed-capacity mutex-protected queue for service-owned events. The queue is bounded, but its mutex means it is not lock-free and must only be used in ordinary user-mode worker context.
- `telemetry_service_receiver.h` provides a portable user-mode receive core that validates records, tracks sequence anomalies, and enqueues accepted events. It is covered by standalone tests.
- `tests/telemetry_service_lifecycle_tests.cpp` provides a test-only fake transport for connect/disconnect/reconnect/stop simulation. It does not exercise Windows transport APIs, service threads, handles, or cancellation.

These are source-review and user-mode test findings, not proof that the service is installed or running on any particular machine.

## 2. Required separation

Keep three independent boundaries:

1. **Existing command pipe:** unchanged. No telemetry bytes, streaming mode, new commands, or driver controls are added to `MarshAV_IPC`.
2. **Filter Manager telemetry connection:** a separate driver-to-service connection used only to deliver notifications.
3. **Service-owned processing queue:** validated, copied event records are passed to a worker for counters and future read-only diagnostics. The worker has no file-write, process-control, or kernel-command interface.

There is no service-to-driver command protocol in v1. A received event can never cause the service to reply with an instruction to block, delay, rewrite, quarantine, or delete a file.

## 3. Connection authorization is a release blocker

The service README documents the LocalService account, but the reviewed source does not establish that a dedicated service SID is configured in SCM or present in the running service token. Do not assume it is.

Before implementation:

- Inspect the installer and actual SCM configuration.
- Explicitly configure and verify a dedicated service SID for `MarshProtectionService` if the selected Windows service model supports it.
- Confirm the SID is present in the service process token at runtime.
- Build the Filter Manager communication-port security descriptor so only that intended service identity can connect; do not grant access to all interactive users or all LocalService services as a shortcut.
- Verify the descriptor and connection behavior under the actual installed service identity in a disposable VM, with normal Windows security settings.
- Have the endpoint ACL and service-token design independently reviewed.

If the dedicated identity cannot be established and verified, stop: do not create a broadly accessible communication port. The current named-pipe ACL is not a template for the driver endpoint.

The driver must treat every connection and message as untrusted. Endpoint ACLs reduce who can connect; they do not remove the need for strict message validation.

## 4. Receive and validation pipeline

Proposed flow:

1. The service starts its telemetry subsystem independently of the named-pipe server.
2. It connects to the documented Filter Manager communication port using the reviewed endpoint name and authorization model.
3. A fixed number of receive operations are posted, each with a fixed-size buffer large enough for the Filter Manager message header plus exactly one 48-byte MFEV record.
4. On completion, the receiver validates the transport completion length before reading the payload.
5. It passes only the payload bytes to `ParseEvent`. The parser must receive exactly 48 bytes and must reject malformed fields.
6. It copies the decoded `Event` into service-owned memory. It never retains a pointer into a Filter Manager receive buffer.
7. It observes the sequence number using a tracker owned by the connection's receiver thread.
8. It enqueues accepted events using a fixed-capacity service queue. The receive path does not scan files, access the network, update the UI, or wait for a consumer.
9. A separate worker drains the queue and updates aggregate diagnostics only.

No variable-length allocation is based on message-provided lengths. No paths, file contents, command lines, handles, pointers, or kernel addresses are added to v1.

### Sequence policy

- First sequence 1: accept and count as first.
- First sequence greater than 1: accept and count a gap; the stream may have begun after events were already dropped.
- Exact next sequence: accept and count in-order.
- Forward jump: accept the current event and count a gap.
- Duplicate or regression: count and reject that record from the processing queue.
- Zero: parser rejects it; count it as malformed/invalid input.
- Reset sequence state only after a newly established connection, never merely because a receive operation was reposted.

A gap is a telemetry-quality warning, not a clean scan, malware verdict, or proof of a particular cause. Duplicates and regressions are diagnostic events; they must not crash or reset the receiver.

## 5. Bounded resources and overload behavior

Use fixed limits selected and documented before implementation:

- Fixed receive-slot count; no receive-slot growth in response to traffic.
- Fixed receive-buffer size: transport header plus the v1 record.
- Fixed service queue capacity; use the existing bounded queue only in ordinary user-mode context.
- Fixed worker count; no thread-per-event design.
- No unbounded event history, string accumulation, or per-event file lookup.
- Counters are numeric and saturating or otherwise protected against integer wraparound.

When the service queue is full, drop the new event, increment a queue-drop counter, and continue receiving. Do not block the receiver waiting for queue capacity. When the driver-side queue is full or the service is disconnected, the driver must independently count those losses according to the kernel-side design.

The service must distinguish at least:

- connection attempts, successful connections, disconnects, and reconnects;
- received transport messages;
- malformed/rejected messages, by bounded reason category;
- accepted events;
- sequence gaps, duplicates, and regressions;
- service-queue drops;
- current queue depth and high-water mark;
- receive/transport errors and shutdown cancellations.

Counters are telemetry diagnostics only. A low or zero count does not prove complete filesystem coverage.

## 6. Threading and lifecycle

Keep the existing named-pipe server and its request/response behavior unchanged. The telemetry subsystem has its own lifecycle and stop signal.

Proposed lifecycle states:

- `Stopped`
- `Starting`
- `Disconnected`
- `Connected`
- `Stopping`
- `Failed`

Required behavior:

- A connection failure is reported as unavailable telemetry; it must not fail open into a permissive endpoint or change Defender settings.
- Unexpected disconnect transitions to `Disconnected`; the service may retry with bounded backoff and a stop-aware wait.
- A successful reconnect creates fresh per-connection sequence state.
- Repeated failures must not create unbounded threads, handles, or log output.
- Service stop first prevents new receive work, signals the telemetry subsystem, cancels or completes outstanding receives using the documented Filter Manager API contract, waits for receiver/worker threads to exit, releases buffers and handles, and only then reports the subsystem stopped.
- Driver unload ordering is the driver's separate responsibility: close the communication server port before unregistering the minifilter, and ensure no worker can touch filter-owned state after teardown begins.
- Every partial-startup failure path must unwind only resources that were successfully initialized.

The exact cancellation, overlapped-I/O completion, and handle-close sequence must be verified against the supported Filter Manager API documentation before code is written. Do not guess at cancellation semantics.

## 7. Diagnostics and existing IPC compatibility

Do not change the existing `MAV1 STATUS` response contract as part of the first receiver implementation. A later UI/diagnostics change may expose a sanitized snapshot through a separately reviewed interface.

The first receiver milestone should log only bounded, non-sensitive state transitions and aggregate counters. Do not log raw transport buffers, file paths, process command lines, or arbitrary driver-supplied strings.

Telemetry status must be labeled accurately, for example:

- `unavailable`: not connected or not initialized;
- `connected`: transport connected, not proof of complete event coverage;
- `degraded`: drops, malformed messages, or sequence anomalies observed;
- `stopping` / `failed`: lifecycle state.

Never present `connected` as real-time protection, a successful scan, or a clean security result.

## 8. Test plan before integration

All first-stage tests remain user-mode tests and do not require loading the prototype driver.

1. Parser: retain the existing exact-length and field-validation tests.
2. Sequence tracker: retain first/in-order/gap/duplicate/regression/reset/wraparound tests.
3. Queue: retain empty/full/FIFO/drop/accounting/concurrent producer-consumer tests.
4. Receiver harness: **implemented as a test-only fake transport** that feeds byte buffers into the portable service receiver core.
5. Lifecycle simulation: **implemented for connect/disconnect/reconnect, interrupted and oversized payloads, stop while idle, stop with queued records, and post-stop delivery rejection**. This does not test real Windows I/O cancellation, thread joins, handles, or partial service startup.
6. Fault injection: parser and receiver tests cover malformed payloads and queue saturation. Real transport completion and cancellation fault injection remains pending until a reviewed adapter exists.
7. Resource checks: the fake transport uses fixed-capacity receiver queues. Real receive-slot, thread, and handle lifetime checks remain pending.
8. Service compatibility: run existing status and Authenticode smoke tests unchanged after any future service build.
9. Independent review: review endpoint ACL, service identity, Filter Manager API usage, cancellation, and shutdown ordering before any driver integration.

No test in this plan authorizes loading the current minifilter prototype. Keep Microsoft Defender, Secure Boot, HVCI/Memory Integrity, and normal kernel code-integrity settings enabled.

## 9. Implementation gate and current status

Do not implement the Filter Manager connection until all of these are resolved:

- dedicated service identity and verified endpoint ACL;
- exact Filter Manager receive/cancellation API contract;
- fixed receive-slot and queue capacities;
- documented lifecycle and shutdown ordering;
- fake-transport receiver tests;
- independent review of the security boundary.

| Component | Current status |
|---|---|
| 48-byte protocol parser | Implemented and user-mode tested |
| Sequence tracker | Implemented and user-mode tested |
| Bounded service-owned queue helper | Implemented and user-mode tested |
| Portable service receiver core | Implemented and user-mode tested |
| Test-only fake transport lifecycle simulation | Implemented and user-mode tested; not a real Windows transport |
| Filter Manager connection in service | Not implemented |
| Service receive loop and real lifecycle | Not implemented |
| Dedicated service SID / telemetry-port ACL verification | Not established by reviewed source |
| Kernel event queue and delivery worker | Not implemented |
| Driver-to-service telemetry | Not implemented |
| Malware scanning, blocking, quarantine, or verdicts in this path | Not implemented |

## References for implementation-time verification

- [Filter Manager communication ports](https://learn.microsoft.com/windows-hardware/drivers/ifs/communication-between-user-mode-and-kernel-mode)
- [FilterConnectCommunicationPort](https://learn.microsoft.com/windows/win32/api/fltuser/nf-fltuser-filterconnectcommunicationport)
- [FilterGetMessage](https://learn.microsoft.com/windows/win32/api/fltuser/nf-fltuser-filtergetmessage)
- [FltCreateCommunicationPort](https://learn.microsoft.com/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltcreatecommunicationport)
- [Loading and unloading a minifilter](https://learn.microsoft.com/windows-hardware/drivers/ifs/loading-and-unloading)
