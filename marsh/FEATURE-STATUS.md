# MarshAntiVirus protection status — 0.5.11 review branch

This status distinguishes working integrations from aspirations. A feature is not “Yes” merely because a switch, card, roadmap item or source file exists. Windows CI proves the build and regression suite passed; it does not certify detection rates or prove installation on a user's device.

| Capability | Honest status | Current implementation and what is still required |
|---|---|---|
| Local file scanning | Partial | SHA-256 signed definitions, bounded PE/script heuristics and bounded ZIP inspection. RAR/7z/CAB/ISO, every file type and unlimited file sizes are not covered. |
| Real-time file protection | Yes via Microsoft Defender when Windows reports the Defender antivirus engine and real-time protections active | Marsh now offers an explicit, administrator-confirmed action to enable Defender real-time, behavior, script scanning, Controlled Folder Access and Network Protection block mode, then verifies the reported state. Marsh's own Node watchers still cover selected folders only; keep Defender as the system-wide engine. |
| System-wide pre-execution protection | Yes via Microsoft Defender when its antivirus engine and real-time protection are active | Windows Defender scans files as Windows sees them and can block detected files/processes. Marsh itself still has no minifilter driver; a Marsh-owned pre-operation filter remains a separate signed-driver milestone. |
| Ransomware protection | Yes via Microsoft Defender Controlled Folder Access when enabled | Marsh now offers a confirmed action to enable and verify Defender Controlled Folder Access, alongside real-time/behavior protection. CFA can block untrusted apps from changing protected folders. Marsh canaries remain alert-only and do not provide rollback or guaranteed recovery. |
| Browser malware/phishing analysis | Partial | Signed domain blocking plus bounded local DOM/inline-script checks for suspicious dynamic execution, unsafe credential destinations and hidden unsandboxed frames. Heuristics warn only. External script response bodies, all network responses and downloaded file bytes are not comprehensively inspected. |
| Phishing and scam protection | Yes via Defender Network Protection when block mode and cloud protection are verified; Marsh page checks are supplemental | The confirmed Defender action requests Network Protection block mode, which can block dangerous websites across supported apps. Windows must confirm it is active. SmartScreen adds browser-specific protection where supported. No product can guarantee all new phishing or scam detection. |
| Non-LLM malware AI | Algorithm prototype | Local L2-regularized logistic-regression feature extraction, inference, and a guarded trainer now exist. No model is bundled or active: a representative, provenance-tracked benign/malicious PE dataset and held-out validation meeting the false-positive/recall gates are required before installing weights. It is not an LLM and sends no files to a cloud model. |
| Firewall | Yes — Windows integration | Marsh controls Windows Defender Firewall profiles and creates per-application inbound/outbound rules using netsh advfirewall. This is not a custom WFP callout, IDS/IPS or deep packet inspection engine. Keep Windows Firewall enabled. |
| Kernel-level Marsh protection | No | Driver inventory and Windows kernel-security posture are read-only. The minifilter design is feasible but no Marsh driver is installed, signed or attached. ELAM/PPL are separate certified milestones. |
| Custom WireGuard VPN | No | Existing tool only manages profiles already configured in Windows. Marsh has no WireGuard tunnel service, VPN endpoints, operated server fleet, DNS routing/kill switch or leak-test evidence. A working product needs all of those; bundling WireGuard alone is not a VPN service. |
| Password manager | No | Removed from the user-facing UI and Electron IPC allowlist. The old vault source remains dormant for compatibility/test purposes, not exposed as a product feature. |
| Identity monitoring | No | No identity or dark-web monitoring feature is included. |
| Driver safety | Read-only audit | Driver images, including signed drivers, are inspected for evidence; the audit never automatically disables, blocks, modifies or quarantines genuine drivers based on age, publisher or heuristics. |

The Defender “Yes” statuses are conditional on Windows reporting the Microsoft Defender engine active and the requested protections enabled. Phishing/malicious-site blocking additionally requires Network Protection to report block mode (value 1), Microsoft Defender Antivirus to be active, and cloud protection to be enabled; audit mode does not block. If another antivirus provider or device policy controls Defender, Marsh reports the actual state and does not force changes. These protections are Windows-owned, not a Marsh kernel driver.\n\n## Implementation gates before stronger claims

### File-system and kernel layer
1. Continue with a minimal Windows Filter Manager minifilter prototype in observation-only mode. Keep complex parsing, ML, archive logic and network requests in user mode.
2. Add authenticated bounded communication with the protected service and measurable coverage/queue-drop health.
3. Test only in disposable, snapshotted virtual machines with Secure Boot and HVCI enabled; use Driver Verifier only in those disposable VMs.
4. Complete driver lifetime/IRQL/reentrancy/paging-I/O/unload review, filesystem and security-product compatibility, applicable Microsoft signing and HLK/WHCP gates.
5. Only then consider narrow pre-operation deny decisions for a verified high-confidence malicious file. Unknown verdicts, service timeouts and ambiguous drivers must fail safely.

### Ransomware and recovery
- Add observable process attribution and carefully bounded containment; do not kill processes based only on canary or heuristic suspicion.
- Offer explicit, user-approved Defender Controlled Folder Access integration and confirm its actual Windows state rather than claiming Marsh implements it.
- Recovery needs independently verified backups or a separate recovery environment. A local watcher cannot restore data already encrypted or destroyed.

### Browser and phishing
- Keep page inspection local and bounded. Add separately reviewed browser download-to-desktop scanning through an authenticated Native Messaging host before making download claims.
- Do not claim visibility into all encrypted network response bodies. Browser heuristics remain advisory until tested on representative benign and malicious corpora.

### Malware model
- Curate the feature dataset with trustworthy provenance, duplicates removed, family/time-based separation and a held-out set.
- The trainer rejects insufficient datasets and models that fail at least 90% held-out recall with no more than 1% false positives. Those thresholds are release gates, not proof of universal detection.
- Review model weights and sign/pin the exact artifact before packaging it. Until then, inference reports model-not-installed.

### WireGuard VPN
- Use the supported Windows embeddable WireGuard service/library, a least-privileged service boundary, authenticated configuration, DNS leak protection, an IPv4/IPv6 kill switch, reconnect handling and clear connection state.
- Operate or explicitly provision trusted VPN server endpoints, key rotation, routing, DNS resolvers, capacity, privacy policy and independent DNS/IP leak tests. Do not label the feature Yes before a tunnel is connected and tested.

Keep Microsoft Defender, Windows Firewall, Secure Boot, Memory Integrity and Windows recovery protections enabled throughout development.
