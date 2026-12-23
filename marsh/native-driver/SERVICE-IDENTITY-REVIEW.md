# Service identity and telemetry-port security review

**Status: source review only. No installer, service, or driver behavior is changed by this document.**
**Decision: the Filter Manager communication port remains blocked pending identity configuration, runtime verification, ACL review, and independent testing.**

## 1. Files reviewed

- \`marsh/native-service/install-service.ps1\`
- \`marsh/native-service/src/service.cpp\`
- \`marsh/native-service/README.md\`
- \`marsh/native-driver/MarshFsObserver.c\`
- \`marsh/native-driver/SERVICE-RECEIVER-DESIGN.md\`

## 2. Findings from the current source

### Service logon identity

The installer creates \`MarshProtectionService\` with the service account \`NT AUTHORITY\\LocalService\`. The native-service README describes the same account.

### Dedicated service SID

The reviewed installer does not configure a service SID type. It does not call \`sc.exe sidtype\` and does not call \`ChangeServiceConfig2\` with \`SERVICE_CONFIG_SERVICE_SID_INFO\`.

Therefore, the repository source does not establish that the running service token contains the dedicated \`NT SERVICE\\MarshProtectionService\` SID. This is a source finding, not a claim about the current state of a particular installed machine.

Windows distinguishes the service logon account (LocalService here) from the optional service SID associated with the service name. The SCM can add that service SID to the service process token when the service is configured for a non-NONE SID type. The \`UNRESTRICTED\` type adds the service SID to the token; the \`RESTRICTED\` type additionally changes the restricted SID list and has broader compatibility implications. Do not select RESTRICTED without a separate least-privilege and compatibility assessment.

### Existing named pipe is not a template

The current \`MarshAV_IPC\` named pipe deliberately accepts local interactive users, as well as SYSTEM and Administrators. The native service exposes only the existing read-only status and Authenticode operations on that pipe.

That endpoint's access policy is not suitable for a kernel-to-service telemetry port. The new port must not inherit the interactive-user ACE or grant access to every process running as LocalService.

### Driver endpoint requirements

The current minifilter has no communication port. Microsoft documents that \`FltCreateCommunicationPort\` receives a security descriptor through \`OBJECT_ATTRIBUTES\`, requires \`OBJ_KERNEL_HANDLE\`, and that the server port must eventually be closed with \`FltCloseCommunicationPort\`.

Microsoft's \`FltBuildDefaultSecurityDescriptor\` helper creates a descriptor that allows SYSTEM and administrators. That default alone does not grant the LocalService-hosted Marsh service access. Any future descriptor must be deliberately designed and reviewed to grant connection rights to the verified Marsh service SID while retaining only the necessary administrative/system access.

Do not use a broad LocalService, Authenticated Users, Everyone, or interactive-user ACE as a shortcut.

## 3. Required verification before any port implementation

1. Decide the service SID policy with a Windows service-security reviewer. Do not silently assume that enabling a service SID makes the process restricted; the unrestricted and restricted types have different token semantics.
2. Configure the selected SID type through the supported Service Control Manager configuration mechanism in a separately reviewed installer change.
3. Restart the service as required for the configured identity to appear in its process token.
4. Verify the configured SID type and service SID from SCM, and independently verify that the actual running service process token contains the expected enabled SID.
5. Verify that the service continues to pass its existing status and Authenticode smoke tests under its intended LocalService identity.
6. Design the Filter Manager port DACL around the verified service SID. Include no broad LocalService or interactive-user grant.
7. Have the DACL, service token, port connection callback, and teardown design independently reviewed before creating the port.
8. Test connection allowed for the intended service and denied for an ordinary local user process in a disposable VM with normal Windows security settings.
9. Keep the existing named-pipe protocol unchanged and separate from the telemetry port.

A configured SID reported by SCM is not, by itself, proof that the expected SID is enabled in the running process token or that the port DACL is correct.

## 4. Read-only diagnostics

On a machine where the service is already installed, an administrator can inspect its configured SID type and assigned service SID using the Windows Service Control utility's query/show commands. These are inspection operations; they do not configure or enable a SID.

Do not change service configuration on the development VM as part of this source-review milestone. Any installer change needs a reviewed upgrade/rollback plan and compatibility testing first.

## 5. Current decision

| Item | Finding |
|---|---|
| Service logon account | LocalService, configured by installer |
| Dedicated service SID type | Not configured by reviewed installer source |
| Actual running process token | Not verified by source review |
| Existing named-pipe ACL | Allows local interactive users; not reusable for telemetry |
| Filter Manager communication port | Not implemented |
| Telemetry-port DACL | Not designed or verified |
| Runtime allow/deny tests | Not performed |
| Installer changes | None made |

**Release gate:** no Filter Manager communication port, service receiver wiring, or kernel event delivery should be implemented until the service SID is configured and verified, the port DACL is independently reviewed, and the actual Windows API lifecycle/cancellation contract is documented and tested.

## References

- [SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)
- [Configuring a Service Using SC](https://learn.microsoft.com/en-us/windows/win32/services/configuring-a-service-using-sc)
- [FltCreateCommunicationPort](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltcreatecommunicationport)
- [FltBuildDefaultSecurityDescriptor](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltbuilddefaultsecuritydescriptor)
