# Marsh kernel and platform protection roadmap

**Status:** architecture and read-only posture reporting  
**Current application version:** 0.5.11  
**Last reviewed:** 2026-12-21

## Non-negotiable safety rules

- Never disable Secure Boot, kernel-mode code-signing enforcement, Microsoft Defender, Tamper Protection, Memory Integrity, or Windows recovery to make Marsh easier to install.
- Never install a test-signed driver on a normal daily-use computer.
- Do not ship or load an unfinished kernel driver. A defective kernel component can crash Windows, corrupt data, or prevent startup.
- Never claim kernel or firmware protection when Marsh has only queried a Windows setting.
- Keep a verified uninstall and recovery route before introducing any boot-start or kernel component.
- Keep user data and recovery media outside the trust boundary of the installed Windows system.

## What v0.5.11 actually does

The Protection page performs a read-only query of Windows-reported security configuration:

- UEFI Secure Boot status and TPM presence/readiness.
- Virtualization-based security and Memory Integrity (HVCI).
- Kernel-mode hardware-enforced stack protection, Secure Launch, and SMM firmware measurement indicators when Windows reports them.
- The vulnerable-driver blocklist policy value when explicitly available, including the documented HVCI enforcement relationship.
- Microsoft Defender service, antivirus, real-time, and Tamper Protection status.
- Controlled Folder Access mode.

The assessment never changes a setting. Missing values are shown as unknown, not guessed to be enabled or disabled.

**Not implemented by Marsh in 0.5.11:** a file-system minifilter, an ELAM driver, PPL service registration, kernel memory scanning, firmware attestation, or an independent recovery environment. The native service still exposes status and Authenticode verification; it is not yet the scanning engine.

## Target architecture

### 1. Keep the user-mode engine and kernel component separate

The kernel component should remain a small file-system enforcement and telemetry layer. Complex file parsing, archive extraction, network reputation, AI analysis, definition downloads, and user-interface work belong in the user-mode service.

The future minifilter should:

- Use the Windows Filter Manager framework and a Microsoft-assigned altitude in the appropriate load-order group.
- Observe only the file-system operations required by the documented product policy.
- Pass bounded metadata and file identifiers to an authenticated user-mode service.
- Validate all messages, lengths, identifiers, and state transitions.
- Apply narrow, explicit enforcement decisions; never treat a timeout, service crash, malformed response, or unknown verdict as proof of malware.
- Avoid network requests and complex/untrusted file parsing in kernel mode.
- Maintain bounded queues and timeouts so a stalled user-mode service cannot indefinitely stall file I/O.
- Log its effective coverage and any dropped events so Marsh never claims complete monitoring when it has gaps.

A minifilter is not a universal kernel monitor. It can observe and filter file-system I/O; it does not provide full visibility into every kernel subsystem, firmware, DMA device, or hardware component.

### 2. Driver-development and altitude gates

Use the Windows Driver Kit and Microsoft's Filter Manager minifilter samples as the starting point. Do not invent an altitude. Each minifilter needs a unique altitude, and Microsoft assigns the altitude after the appropriate request.

Do not add a driver package to the consumer installer until all of these gates are complete:

1. A documented threat model, operation coverage list, privacy review, and recovery plan.
2. A minimal observation-only prototype that does not block or modify file operations.
3. Code review for callback lifetime, memory ownership, IRQL constraints, re-entrancy, cancellation, paging I/O, and unload behavior.
4. Compatibility testing with supported Windows versions, storage stacks, encryption products, backup software, and other security filters.
5. Tests with Memory Integrity/HVCI enabled.
6. Driver Verifier and stress testing in disposable virtual machines with snapshots, never on a primary computer.
7. HLK/WHCP certification and the applicable Microsoft production signing process.
8. Signed installer/uninstaller, rollback, crash recovery, and support diagnostics.

Driver Verifier can intentionally expose defects by causing a bug check. It must only be used in a disposable test environment.

### 3. ELAM and PPL are separate milestones

Protected Process Light is not a flag that an ordinary application can set on itself. Microsoft's anti-malware service protection design requires a certified ELAM driver and signed service-certificate information embedded in the ELAM resource section. ELAM is an early-boot component and needs its own certification and compatibility work.

Do not mark PPL as active until Windows has successfully registered the Marsh service as a protected anti-malware service and the registration can be independently verified after reboot.

### 4. Firmware and recovery

Secure Boot, TPM measurements, System Guard, and SMM firmware measurement provide useful signals, but a local report is not a guarantee that firmware is trustworthy. Firmware recovery must use hardware-manufacturer-supported procedures.

The recovery environment must be independently verifiable and must not depend on the installed Windows system, its local service, or credentials stored only on the protected disk. Recovery media and backups need integrity checks and restoration drills.

## Release acceptance criteria

A release may claim **kernel file-I/O monitoring** only after a certified minifilter is installed, its signed binary identity is verified, the filter is attached to the expected volumes, and its health/coverage state is independently confirmed.

A release may claim **PPL-protected service** only after ELAM certification, signed service metadata, and successful Windows PPL registration are confirmed.

A release may claim **firmware integrity verification** only when it has hardware-backed evidence with a clearly described trust model. Merely reading Secure Boot or TPM status is not firmware attestation.

No percentage or “full coverage” badge should be shown unless the underlying coverage is measured, testable, and bounded by an explicit platform support matrix.

## Microsoft references

- [About file-system filter drivers](https://learn.microsoft.com/windows-hardware/drivers/ifs/about-file-system-filter-drivers)
- [Load-order groups and altitudes for minifilter drivers](https://learn.microsoft.com/windows-hardware/drivers/ifs/load-order-groups-and-altitudes-for-minifilter-drivers)
- [Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/desktop/Services/protecting-anti-malware-services-)
- [Early Launch Anti-Malware (ELAM)](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-anti-malware)
- [Driver signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing)
- [Driver Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/driver-verifier)
- [Enable Memory Integrity](https://learn.microsoft.com/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)
- [Microsoft recommended driver block rules](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)

