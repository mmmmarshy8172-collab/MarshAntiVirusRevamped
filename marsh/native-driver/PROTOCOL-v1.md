# Marsh File Event Protocol v1

**Status: design only. Not implemented.** This document defines a proposed telemetry-only message contract for a future minifilter-to-service channel. It does not authorize loading the prototype, creating a communication port, or changing Windows security settings.

## 1. Scope and invariants

Protocol v1 carries a small notification that a file-create callback was observed. It is not a scan result and does not indicate that a file is safe or malicious.

- Fixed-size messages only; no variable-length strings or payloads.
- No file contents, paths, command lines, handles, pointers, kernel addresses, or verdicts.
- No user-mode-to-kernel commands in v1.
- Delivery is best effort. Missing telemetry must never be interpreted as a clean result.
- The callback must not wait for the service, perform scanning, access the network, or update UI.
- Existing Windows security controls, including Microsoft Defender, remain enabled.

## 2. Wire format

All integer fields are unsigned and little-endian. The v1 record is exactly **48 bytes**. Do not serialize a native C structure directly: define the wire layout explicitly and use compile-time size/offset checks in any future implementation.

| Offset | Size | Field | v1 rule |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII MFEV (0x5645464D as a little-endian integer) |
| 4 | 2 | version | 1 |
| 6 | 2 | header_size | 48 |
| 8 | 4 | total_size | 48 |
| 12 | 4 | event_type | 1 = PRE_CREATE_OBSERVED |
| 16 | 4 | flags | Only bit 0 is defined; all other bits must be zero |
| 20 | 4 | reserved0 | Must be zero |
| 24 | 8 | sequence | Per-connection unsigned sequence, starting at 1 |
| 32 | 4 | process_id | PID when known; zero when unavailable |
| 36 | 4 | reserved1 | Must be zero |
| 40 | 8 | timestamp_100ns | UTC system-time ticks since 1601-01-01; zero when unavailable |

### Flags

- 0x00000001 — PROCESS_ID_VALID: process_id is populated.
- 0x00000000 — no optional metadata is asserted.

If PROCESS_ID_VALID is clear, process_id must be zero. If it is set, the PID is still observational metadata and must not be treated as an identity or authorization token.

## 3. Receiver validation

The service must reject a message before queueing it unless all checks pass:

1. The transport-reported message length is exactly 48 bytes.
2. magic, version, header_size, and total_size match this specification.
3. event_type is a recognized v1 value.
4. No undefined flag bits are set.
5. Both reserved fields are zero.
6. If PROCESS_ID_VALID is clear, process_id is zero.
7. Sequence is nonzero. Track gaps, duplicates, and regressions as telemetry-quality diagnostics; do not treat a gap as evidence of a clean scan.
8. Copy validated fields into a service-owned record. Never retain pointers into a transport buffer.

Unknown versions and unknown event types are rejected, not guessed or partially parsed. Do not attempt to parse a future larger message as v1.

## 4. Connection and service behavior

A future implementation should use the documented Filter Manager communication-port model rather than inventing a custom kernel IPC mechanism.

- Apply a restrictive endpoint security descriptor; only the intended service identity should connect.
- Validate connection state and every message independently.
- Keep the receive callback short: validate, copy, enqueue, return.
- Use a bounded service queue. On saturation, increment a dropped-event counter and continue; never block the kernel callback waiting for capacity.
- Expose counters such as received, rejected, dropped, duplicate, and sequence-gap counts to diagnostics.
- Treat disconnect/reconnect as normal lifecycle events. Reset per-connection sequence tracking on a new connection.
- Do not expose a general-purpose command channel from the service to the driver in v1.

The precise service identity, endpoint ACL, port lifecycle, and Filter Manager callback contracts require implementation-time review against current Microsoft documentation and the actual service installation model.

## 5. Parser test vectors

A future parser test suite should include:

- Valid 48-byte v1 event with PID and timestamp.
- Valid event with PID unavailable and PID field zero.
- Every truncation length from 0 through 47.
- 49-byte and larger messages.
- Wrong magic, version, header size, or total size.
- Unknown event type and undefined flag bits.
- Nonzero reserved fields.
- PID nonzero while the PID-valid flag is clear.
- Sequence zero, duplicate sequence, regression, and a sequence gap.
- Disconnect during delivery, reconnect, queue saturation, and service shutdown.

Malformed input must be rejected without crashes, unbounded allocation, or state corruption. Queue saturation must be observable and must not stall file I/O.

## 6. Explicit non-goals

Protocol v1 does not implement file scanning, content inspection, pre-execution prevention, quarantine, ransomware protection, browser inspection, or a replacement for Microsoft Defender. A PRE_CREATE_OBSERVED event only means the prototype's callback saw a create notification; it is not a security verdict.

## 7. Readiness gate

Before any implementation is considered, review the actual service IPC and lifecycle code, have the protocol independently reviewed, implement parser and queue tests, run static analysis, and validate compatibility in a disposable VM under normal Windows security settings. Do not load the current observation prototype or trust its local test certificate as part of this design milestone.
