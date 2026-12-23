# Native service IPC integration assessment

**Status: source review and design only. No service or driver behavior is changed by this document.**

Reviewed on branch `review/cloudflare-browser-updater`:
- `marsh/native-service/src/service.cpp`
- `marsh/native-service/src/client.cpp`
- `marsh/engine/nativeServiceClient.js`
- `marsh/app/bridge.js`
- `marsh/native-service/README.md`

## Existing IPC contract

The native service exposes `\\\\.\\pipe\\MarshAV_IPC` as a local, first-instance, byte-mode named pipe. It accepts one newline-terminated UTF-8 request per connection and returns one newline-terminated JSON response before disconnecting.

Current commands are:
- `MAV1 STATUS`
- `MAV1 VERIFY_AUTHENTICODE <base64-encoded UTF-8 path>`

The client executable authenticates the server using the named-pipe server PID and SCM service configuration before sending a request. The JavaScript wrapper invokes that executable as a child process; the UI currently surfaces service health only. This path is request/response IPC, not a persistent event channel.

## Compatibility findings

1. **Do not repurpose the existing pipe as a telemetry stream.** Its one-request/one-response lifecycle and current client assumptions make a streaming change a compatibility risk.
2. **Keep the existing status and Authenticode commands stable.** The UI and JavaScript wrapper depend on their current response fields.
3. **Treat the driver telemetry protocol as a separate contract.** The 48-byte `MFEV` record in `PROTOCOL-v1.md` is not currently implemented or consumed by the service.
4. **The current service has no minifilter connection, Filter Manager message receiver, event parser, event queue, or telemetry UI.** The service's present capabilities must not be described as kernel monitoring.
5. **The pipe ACL permits local interactive users to read/write the endpoint.** The client authenticates the server, but the service does not perform a separate per-client identity handshake. Preserve the current read-only command boundary; do not add privileged actions to this endpoint.

## Recommended integration boundary

If the telemetry design passes independent review, add it as a distinct, service-owned subsystem rather than changing the existing CLI protocol:

- Keep `MarshAV_IPC` for its current short request/response commands.
- Give driver-to-service telemetry its own Filter Manager communication connection, with access restricted to the intended service identity.
- Parse every received record strictly against `PROTOCOL-v1.md`; reject malformed, unknown-version, unknown-type, or invalid-reserved-field records.
- Treat events as best-effort observations. Count malformed, dropped, disconnected, and reconnect events. A missing event must never be interpreted as evidence that a file is safe.
- Keep the service's event handling bounded and separate from the existing command pipe and UI process.
- Expose only sanitized, read-only health/telemetry summaries to the desktop UI in a later, separately reviewed change. Do not expose arbitrary kernel commands or file-write actions.

## Required review before implementation

- Confirm the exact Windows service account, service binary path, installer ACLs, and service recovery behavior from the installer and package.
- Independently review the Filter Manager communication-port security boundary and service connection lifecycle.
- Specify shutdown ordering, reconnect behavior, queue limits, parser limits, and health counters before writing receiver code.
- Add user-mode parser tests for valid records, truncated/oversized records, invalid magic/version/type/flags, nonzero reserved fields, sequence anomalies, disconnects, and queue saturation.
- Review the current Authenticode endpoint separately for path and response-data exposure; do not expand its permissions as part of telemetry work.
- Keep the observation-only driver unloaded. Do not trust its local test certificate or weaken Secure Boot, HVCI, Defender, or kernel code-integrity settings.

## Current capability statement

The existing native service provides read-only service status and Authenticode verification. The minifilter source remains an observation-only build scaffold; it is not installed, loaded, or connected to the service. No kernel event telemetry is currently delivered to Marsh.
