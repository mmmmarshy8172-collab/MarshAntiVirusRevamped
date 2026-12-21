## 0.5.11 review-branch follow-up — Defender web protection\n\n- Extended the confirmed Defender activation request to include Network Protection block mode for malicious/suspicious site connections across supported apps. Its actual state is verified separately; unsupported or policy-controlled devices are not marked protected.\n\n## 0.5.11 review-branch follow-up — Defender protection activation\n\n- Added an administrator-confirmed action to enable and verify Microsoft Defender real-time, behavior, script and Controlled Folder Access protections. It does not disable Tamper Protection or alter allowed-app/protected-folder lists.\n- Clarified that system-wide pre-execution and ransomware prevention are supplied by Windows Defender when its engine and controls are active; Marsh's own minifilter and canary containment remain unfinished.\n\n## 0.5.11 review-branch follow-up — browser inspection and malware-ML prototype

- Added bounded, local browser-page analysis for suspicious inline dynamic execution, risky credential-form destinations and hidden unsandboxed frames. The extension warns rather than auto-blocking heuristic-only findings and does not upload page contents.
- Documented browser inspection limits: external script responses, full network bodies and download bytes are not comprehensively scanned.
- Added a non-LLM L2-regularized logistic-regression malware classifier, feature extraction and a guarded JSONL trainer with a held-out validation gate. No trained model is bundled or active until a curated dataset passes the validation requirements.
- Removed the password vault from the desktop UI and preload/main IPC surface. No identity-monitoring feature was added.
- Corrected the dashboard wording so enabled selected-folder watchers are not presented as system-wide or pre-execution protection.
- Updated the feature-status record: Windows Defender Firewall integration is active; Marsh's own minifilter, ransomware containment/recovery and WireGuard VPN remain unimplemented and are not shown as Yes.
## 0.5.11 — Windows security posture visibility

- Expanded the read-only Protection-page assessment to include Windows version, Secure Boot, TPM, VBS, Credential Guard, HVCI, kernel-mode stack protection, Secure Launch, SMM firmware measurement, hypervisor-enforced paging translation, vulnerable-driver blocklist policy, Defender real-time/behavior/network/PUA/cloud/Tamper Protection, Attack Surface Reduction rule modes, and Controlled Folder Access.
- Removed an unsafe inference that HVCI being active proves the separate vulnerable-driver blocklist policy is enabled; missing policy evidence remains unknown.
- Unknown or unavailable Windows evidence remains explicitly unknown; the assessment does not change Windows security settings.
- Added a read-only Windows driver inventory for registered system-driver services, cross-referenced with Plug-and-Play provider, signer, package, and version metadata.
- Driver images are SHA-256 hashed within configured size limits, structurally inspected with bounded PE parsing, and checked with Windows catalog-aware Authenticode status. Signed/allowlisted drivers are still inspected.
- Unsigned, unfamiliar, old, incomplete, or heuristic-flagged drivers are review states only. The driver audit never blocks, stops, disables, modifies, or quarantines installed drivers; incomplete hashes and unparsed images are not reported as clean.
- Corrected the configured audit-mode classification regression in the Windows security posture tests.
- The UI explicitly reports that Marsh's own minifilter, ELAM, and PPL components are not included or registered. No kernel driver is installed or loaded by this release.
- Added a staged kernel-protection roadmap covering Microsoft minifilter altitude assignment, driver signing/certification, isolated VM testing, and ELAM/PPL prerequisites.
- Aligned desktop, lockfile, browser extension, native service/client metadata, installer validation, and regression tests at 0.5.11.

## 0.5.10 — Desktop release update detection

- Ensure the desktop release-checking code is included in the next installable release; the published 0.5.9 tag was built without it.
- Keep update checks independent from signed threat-definition refreshes and compare the published stable GitHub release against the installed Electron app version.
- Updates remain user-reviewed; the app does not silently download or install a release.

## 0.5.9 — Browser warning-page blocking permissions

- Fixed signed browser-domain rules so redirects to the Marsh-branded warning page are authorized for HTTP and HTTPS sites.
- Replaced the unused optional all-sites permission with explicit HTTP/HTTPS host permissions required by Chrome for redirect rules.
- Added runtime permission checks and a visible popup warning when website access is restricted.
- Added regression coverage for 0089.mywbe3.com, warning-page redirects, host permissions, and aligned desktop/native/browser versions at 0.5.9.

## 0.5.8 — Groq hostname insights and desktop update notifications

- Added optional Groq-powered hostname-only explanations to the Marsh-branded browser block page through the Cloudflare Worker. The API key remains a server-side Worker secret; webpage content is not sent. AI output is advisory and never overrides signed threat-list decisions.
- Added the Marsh-Secured liquid-glass blocked-page experience and an optional AI insight panel.
- Added desktop release checks and notifications for newer published versions. Updates are not silently downloaded or installed; users review and install them manually.
- Aligned desktop package, lockfile, browser extension, native C++ service/client version metadata, service installer validation, regression tests, and Windows CI artifacts at 0.5.8.

# Changelog

## 0.5.7 — Automatic native service installation and release alignment

- The elevated per-machine NSIS installer now invokes a dedicated PowerShell service installer after extracting the protected Program Files resources.
- The service installer validates its protected source path, applies restrictive service-directory ACLs, installs or replaces the LocalService service, configures restart recovery, starts it, and requires an authenticated 0.5.7 status handshake.
- Setup reports a clear warning and retains the desktop app's existing PowerShell fallback if the native service cannot start; it does not silently claim native protection is active.
- The normal uninstaller still removes the service, while application upgrades preserve and refresh it.
- Bumped desktop, browser extension, native service/client metadata, and Windows installer artifacts to 0.5.7.

## 0.5.6

- Updated Marsh Web Protection to extension version 0.5.6 and added a separately verified Chrome/Edge ZIP artifact to Windows CI.
- Fixed browser-side trailing-dot domain normalization and certificate-thumbprint whitespace normalization so its canonical signed payload matches the desktop verifier.
- Aligned browser signed-definition refresh to every 30 minutes and added regression checks for extension/desktop version parity, normalization, rule coverage, and refresh timing.

- Fixed interactive-user native service authentication by removing the additional process-object query that can be denied for a LocalService process.
- The client now binds the connected named-pipe server PID to the running SCM service PID, requires a dedicated own-process service, verifies the LocalService account and requires the registered executable path to be the protected Program Files location.
- Added Windows VERSIONINFO resources to the service and client; file properties now identify version 0.5.6.
- Updated the native protocol version and regression checks for the SCM-based identity contract.
- Pipe ACLs, remote-client rejection, LocalService execution and protected Program Files installation remain unchanged.

## 0.5.5 — Dashboard startup and layout repair
- Fixed Content Security Policy hash-source quoting so the dashboard inline initializer is allowed to execute.
- Explicitly placed main content and bottom navigation into separate CSS grid rows; CSS `order` alone does not reorder grid children.
- Added visible application-bridge failure messaging and independent dashboard data loading so a quarantine status problem cannot blank every statistic.
- Added a dashboard refresh control and quarantine status IPC allowlisting.


- Fixed the Electron 45+ `safeStorage.decryptStringAsync()` contract: it resolves to `{ result, shouldReEncrypt }`, not a string. This was the cause of the startup exception in `Buffer.from()` during quarantine key initialization.
- Added `engine/electronSafeStorage.js` to normalize asynchronous and legacy synchronous APIs for protected API credentials and quarantine keys.
- Validates base64 ciphertext and requires a decrypted quarantine key to be exactly 32 bytes before use.
- Re-encrypts values when Electron reports `shouldReEncrypt`, and persists rotated ciphertext after successful validation.
- Quarantine protected-key rotation uses an atomic replacement; if updating the ciphertext file fails, the old ciphertext remains while the validated key stays available in memory.
- Quarantine initialization errors now fail soft: the dashboard can still open, a warning is recorded, and quarantine add/restore operations are disabled rather than risking replacement of existing data.
- Added regression coverage for async result objects, key rotation, legacy sync API compatibility, malformed key results, and startup error handling.
- This corrects a startup crash; it does not add new malware detection capability.

## 0.5.2 — NSIS installer-hook package correction

- Restored `build/installer.nsh` to the distributable source ZIP. The 0.5.2 build script and electron-builder configuration already required this file, but it was omitted from the ZIP archive.
- The hook preserves the native service during application upgrades and removes it through the protected cleanup script during a normal uninstall.
- No signing keys or private credentials are included. Existing Ed25519 public-key pins must be copied into the fresh source tree by the developer.
- Packaging correction only; no new protection capability is claimed.

## 0.5.2 — Dependency remediation development build

- Upgrade the packaging toolchain to electron-builder 27.0.0-alpha.18 to take in patched transitive dependency lines for tar, minimatch, glob and semver.
- Update electron-winstaller to 5.4.4 and pin the nested node-gyp dependency used by @electron/rebuild to 13.2.x.
- Migrate packaging configuration to Electron Builder v27 `fileOptions`.
- Raise dependency audit gate to moderate severity.
- This is a development/QA package because electron-builder 27.0.0-alpha.18 is a prerelease. Do not use for public distribution until it is stable and a Windows installer build passes.

## 0.5.1 — Windows SDK linker fix

- Removed the invalid `Softpub.lib` linker dependency from CMake and the MSVC source pragma.
- Kept `Softpub.h`, which supplies the Authenticode policy declarations.
- Linked `WinVerifyTrust` against the documented `Wintrust.lib` import library.
- Added a regression check to prevent reintroducing `Softpub.lib`.
- This is a build correction; it does not add new protection capabilities or replace Windows runtime testing.

# Changelog

## 0.5.0 — Native Protection Foundation

- Added C++17 Windows Service and Authenticode client targets.
- Added read-only local Named Pipe protocol with a restrictive ACL, remote-client rejection, first-instance binding, request/file-size limits and bounded I/O waits.
- Added pipe-server authentication in the native client using the SCM service PID, registered binary path, actual process image path and SCM-configured LocalService account.
- Added WinVerifyTrust Authenticode verification with cached-chain revocation checks and embedded signer thumbprint extraction.
- Electron prefers the authenticated native verifier, labels the PowerShell fallback, and displays actual native service state.
- Added service install, uninstall and Windows smoke-test scripts.
- Configured a fixed machine-wide Program Files NSIS installation so elevated service installation only copies binaries from the protected application resources directory.
- Hardened native Authenticode verification by holding a stable read-only file handle, rejecting final reparse points, and resolving the final local path from that handle before WinVerifyTrust and signer extraction.
- Improved service startup failure reporting and require an authenticated native-client status handshake before the installer reports success.
- Added a guarded machine-wide NSIS uninstall hook that removes the native service on app removal but leaves it in place during upgrades.
- Hardened service reinstall/uninstall waits and used stable Windows SIDs for directory ACLs.
- Added packaged-resource lookup for the authenticated native client.
- Expanded the regression suite to 137 checks and added native source, installer and path-stability contract checks.
- Native C++ has not yet been compiled or run on Windows; live Windows validation remains a release gate.

## 0.4.1 — Feature activation and Windows integrations

- Added a local email-attachment scanning workflow.
- Added Windows camera/microphone privacy audit and Windows VPN profile management.
- Hardened renderer IPC and added regression tests for integration routes.

## 0.4.0 — Signed intelligence and defensive engine upgrade

- Added signed definition bundle verification, allowlist support, archive inspection limits and improved quarantine metadata authentication.

## 0.5.4

- Fixed the no-pinned-key regression test to explicitly point at a deliberately missing test-only public-key path.
- The test is now isolated from a developer checkout's legitimate `engine/trusted-definition-key.pem`.
- Added an explicit assertion that signed-bundle verification fails closed when no public key is configured.
- No production key-loading behaviour or key material was changed.
