# MarshAntiVirus 0.5.2 — feature status against the nine-phase plan

This status map is conservative. Source code, a UI control, a static test or a roadmap entry is not counted as a live Windows protection capability until it is built and tested on Windows.

| Planned feature | 0.5.2 status | Evidence / remaining work |
|---|---|---|
| Ed25519-signed threat definitions | Implemented in desktop and extension source | Canonical bundles, signature, validity window and monotonic sequence checks. No vendor signing key or hosted feed is supplied. |
| Signed clean-hash allowlist | Implemented in desktop source | Only signed SHA-256 allowlist entries can suppress heuristic-only findings; exact malware and EICAR still take priority. |
| Authenticode publisher allowlist | Partial; native WinVerifyTrust service source added, Windows validation pending | Native C++ `WinVerifyTrust` verifier and signer thumbprint extraction added; PowerShell fallback retained. Native binaries need Windows compilation and smoke testing; cached-only revocation may fail closed. Catalog signer thumbprints are not yet handled. |
| NIST NSRL | Not implemented | No direct NSRL import or provenance-preserving advisory candidate pipeline. |
| PE metadata and entropy inspection | Partial | Bounded PE header/section parser. No full static analysis or disassembler. |
| YARA | Not implemented | No YARA engine or ruleset integration. |
| 7-Zip / broader archives | Not implemented | Bounded custom ZIP/JAR/Office ZIP reader only. RAR, 7z, CAB, ISO, encrypted and ZIP64 formats are not inspected. |
| Native Windows Service | Implemented in C++ source; Windows validation pending | SCM service host runs as LocalService and serves read-only health/signature requests. The executable has not been compiled or run on the target devices. |
| Secured Named Pipe | Implemented in C++ source; Windows validation pending | Local-only pipe, restrictive SDDL, first-instance flag, bounded requests, timeouts. A separate client verifies pipe-server PID, SCM state, executable path and SCM-configured LocalService account. |
| Scanner hosted in Windows service | Not implemented | File scanning, quarantine and real-time monitoring still run in Electron's main process. Closing Marsh exits those functions. |
| `ReadDirectoryChangesW` + ETW | Not implemented | Current file watcher is best-effort Node filesystem watching. No ETW consumer is included. |
| Filesystem minifilter driver | Not implemented | No `.sys` driver. Requires WDK development, signing and dedicated driver/HLK validation. |
| AMSI provider | Not implemented | No COM provider or AMSI registration. |
| Registry / scheduled-task / WMI persistence monitoring | Not implemented | Limited manual process-lineage checks only. |
| Machine-learning PE classifier | Not implemented | Transparent heuristic rules only; no ML model is included or claimed. |
| Ransomware canaries | Partial | Random per-session canaries and burst alerts. No process containment, reliable rollback or VSS snapshots. |
| Browser protection | Partial | Manifest V3 extension verifies signed domain bundles and installs bounded domain rules. No Native Messaging host, full URL reputation, download interception or content inspection. |
| WFP firewall | Not implemented | Existing Windows Firewall profile and per-app controls use command-line tooling; no WFP API/callout implementation. |
| Password / secret storage | Partial | scrypt + AES-256-GCM vault, Electron OS-backed credential storage. No external cryptographic audit or Argon2id migration. |
| VPN / identity protection | Partial | Windows VPN profile manager only. No Marsh VPN servers, identity restoration or continuous dark-web monitoring. |
| WinPE recovery image | Not implemented | No bootable recovery environment. |
| OSV/NVD vulnerability matching | Not implemented | No reliable installed product/version/CPE inventory pipeline. |
| Release security | Partial | Pinned top-level build tools, install-script allowlist, npm audit gate, source tests, signing-key preflight and SECURITY.md. No checked-in lockfile until first Windows build; binaries/installer unsigned; no independent AV certification. |

## 0.5.2 implementation notes

- The native service and authenticated native client are new Windows C++ targets in `native-service/`.
- `build.bat` builds them with CMake and Visual Studio C++ before Electron packaging.
- The native client authenticates the named-pipe server against SCM process state and LocalService identity before using the endpoint.
- The service currently exposes only read-only status and WinVerifyTrust Authenticode operations. It does not host the scanner yet.
- Electron's Tools page reports the actual native service availability; absence is visible and does not get represented as active native protection.
- JavaScript regression suite: 137 checks passed. `npm run check` and the static native-service package checks passed.
- Native C++ compilation, installation, service lifecycle and smoke tests remain pending on Windows 10 22H2 and Windows 11 26H2 physical devices.
