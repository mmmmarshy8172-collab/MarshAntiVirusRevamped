# MarshAntiVirus 0.5.11 — Development Build Status

MarshAntiVirus is a supplemental Windows security application with a Liquid Glass desktop interface, a Node-based scanner, signed threat definitions, encrypted quarantine, and a first native Windows service foundation.

**It is not a replacement for Microsoft Defender.** The native service introduced in 0.5.2 provides read-only health and Authenticode verification only. File scanning, quarantine, and best-effort directory monitoring still run in the Electron main process and stop when the desktop app exits.

## Cloudflare update hosting and application updates

See [`CLOUDFLARE_SETUP.md`](CLOUDFLARE_SETUP.md) and [`cloudflare-update-hub/README.md`](cloudflare-update-hub/README.md) for the GitHub Releases-backed Cloudflare Worker. It proxies the existing signed-definition feed and can stream approved assets from the latest published GitHub Release in the private repository. No R2 bucket is required.

**Update behavior:** MarshAntiVirus checks the latest release metadata at startup and periodically, then displays a notification when a newer version is available. It does not silently download or install updates. The user must open the release notes, download the approved installer, and run it manually. The machine-wide installer targets Program Files and is designed to preserve the native service during an application update.

The Windows CI workflow currently builds and uploads a temporary Actions artifact; it does not publish a GitHub Release automatically. A release must be published separately with reviewed assets attached. This source/build package is not itself a compiled Windows installer.

The browser extension blocks domains in valid signed definitions and performs bounded local page inspection: visible page text, link labels and destinations, inline scripts, a limited sample of external scripts, forms and frames. Known-good domains suppress typo warnings only; they do not bypass page inspection. The optional Groq-powered hostname explanation is separate and advisory: it receives a hostname, not page contents, and cannot override signed threat-list blocking. Keep Microsoft Defender enabled. The native service still provides read-only health and Authenticode verification; Marsh does not yet provide complete kernel-level file interception or a separate firewall packet-filter engine.

## Current development capabilities (0.5.11)

- Local file scanning supports quick, full-volume, custom-folder, running-image and selected-attachment scans. Exact configured SHA-256 matches are eligible for automatic encrypted quarantine; heuristic findings remain review-only.
- Best-effort real-time volume observation and ransomware canary alerts are user-mode monitoring. They are not complete pre-execution interception, guaranteed ransomware prevention, or rollback.
- Browser inspection is local and bounded: up to 200 script elements, 1 MiB of script text, up to 8 fetched external scripts (128 KiB each) within a 1 MiB total script-text budget, 20 fetches per tab per minute, 120 fetches across the extension per minute, and 8 concurrent fetches; also up to 300 links, 100 forms and 100 frames. External script requests omit cookies and referrers, reject redirects, and are limited to the exact page hostname or a short list of exact recognized public CDN hostnames; local/reserved hosts, IP literals, embedded credentials and nonstandard ports are rejected. This URL policy cannot prevent every DNS-rebinding or private-network edge case. Inspection runs after the page begins loading; it may warn or redirect after page scripts have already executed and is not pre-execution website blocking. This does not amount to inspection of every network response or downloaded file.
- The Firewall view reads the active Windows Firewall Domain, Private and Public profiles, including default inbound/outbound actions and logging state. Marsh provides management and per-application rules; Windows Firewall performs the packet filtering.
- The file shredder performs a three-pass overwrite utility, but overwriting cannot be guaranteed on SSDs or storage with wear levelling.
- The optional password breach checker is not a password manager. Password-manager and identity-monitoring features remain excluded.

## What's new in 0.5.8

- Added an optional Groq-powered hostname assessment to the Marsh liquid-glass blocked page. The Cloudflare Worker keeps `GROQ_API_KEY` server-side; only the hostname is sent for analysis, not page contents, paths, query strings, or credentials. Results are cautious, advisory explanations and never change a signed block decision. AI assessment requires the Worker secret and rate-limit binding to be configured.
- Added the Marsh-Secured branded blocked-site experience with a website-blocked explanation and optional AI insight panel.
- Added desktop release notifications: the app checks GitHub-release metadata through the Cloudflare Worker and notifies when a newer version is available. Downloads and installation remain manual.
- Bumped the desktop app, browser extension, native service/client metadata, installer checks, and CI artifact names to 0.5.8.

## Carried-forward features

- The elevated per-machine NSIS setup now automatically invokes `native-service/install-service.ps1` after extracting the service binaries under protected Program Files resources. It registers the service as `NT AUTHORITY\\LocalService`, applies restrictive ACLs, configures restart recovery, starts it, and requires the authenticated native client to confirm the service is running at version 0.5.8.
- If service installation or its authenticated health check fails, setup displays a warning and completes the desktop installation with the existing PowerShell Authenticode fallback available. The app UI reports the native service as disconnected rather than pretending it is active. The service is removed during a true app uninstall and preserved/reinstalled during an app update.
- Updated the desktop app, browser extension, native service/client file metadata, and separate installer/extension artifact names to version 0.5.8.

- Updated Marsh Web Protection to extension version 0.5.8 so its manifest version matches the desktop release. Fixed trailing-dot domain normalization and certificate-thumbprint whitespace normalization, retained Ed25519 verification and anti-rollback checks, and aligned automatic signed-feed refresh to every 30 minutes. The Windows CI build now creates and verifies a separate `dist/MarshAntiVirus-Web-Protection-0.5.11.zip` artifact. This ZIP is separate from the desktop installer.

- Fixed Electron 45+ `safeStorage.decryptStringAsync()` handling: the asynchronous API returns an object containing `result` and `shouldReEncrypt`, not a plain string.
- Added a shared safeStorage adapter for API credentials and quarantine keys, including validation of decrypted 32-byte quarantine keys and persistence of rotated ciphertext.
- Quarantine-key initialization errors no longer prevent the desktop window from opening. Existing quarantine data is preserved; quarantine add/restore are disabled with an explicit warning until the protected key can be opened.
- Added regression tests for async safeStorage object results, key rotation, legacy synchronous API compatibility, malformed keys and fail-soft startup handling.

## Native foundation carried forward from 0.5.2

- Added a native C++ Windows Service (`MarshProtectionService`) intended to run as `NT AUTHORITY\LocalService`.
- Added a restricted named-pipe endpoint (`\\.\pipe\MarshAV_IPC`) with local-only access, first-instance binding, bounded request sizes and I/O timeouts.
- Added a separate native IPC client which authenticates the server PID against Service Control Manager state, checks the registered executable path and confirms the SCM-configured account is LocalService before trusting a response.
- Added direct `WinVerifyTrust` Authenticode verification using cached certificate-chain revocation data. A valid Authenticode signature is not itself a clean verdict; only a publisher thumbprint pinned in signed Marsh definitions may suppress heuristic-only findings.
- Electron now displays actual native-service availability and prefers the native verifier when the service is authenticated and running. Existing PowerShell verification remains an explicitly labelled fallback.
- Added Windows service install/uninstall scripts and an authenticated Windows smoke-test script.
- Added native C++ static contract checks and JavaScript protocol/client tests.

## Compatibility targets

- Windows 10 22H2 x64 (build family 19045).
- Windows 11 x64 (including the 26H2 target build family supplied during development).

The native C++ components target Windows 10 or newer. The source and JavaScript tests were checked in a non-Windows environment; your Windows 10 build compiled the native C++ binaries, but the service still needs live smoke-testing on both your desktop and laptop. Treat Windows runtime compatibility as pending until those tests pass on both machines.

## Build requirements

On a Windows x64 development machine:

1. Install Node.js 22.12 or newer.
2. Install CMake 3.21 or newer.
3. Install Visual Studio 2022 or newer with **Desktop development with C++**, MSVC x64 tools, and a Windows 10/11 SDK.
4. Open a fresh terminal so CMake can discover Visual Studio and the Windows SDK.
5. Extract this project and enter the `marsh` directory.

The Windows builder first compiles both native executables using CMake, then installs npm dependencies, runs the dependency audit, regression tests and JavaScript/static checks, and finally packages the Electron installer.

## Configure signed definitions before building

Marsh does not ship a vendor signing key or a hosted definition feed. Generate your own Ed25519 key pair before building:

```bat
node tools\generate-definition-keys.js "%USERPROFILE%\MarshAVSigning"
```

The private key is written outside the project. Keep it offline and never include it in a ZIP, installer, repository or feed server. The public key is pinned into the desktop engine and browser extension.

Prepare reviewed UTF-8 input files containing one item per line and sign a bundle with an increasing sequence number:

```bat
node tools\sign-definitions.js malware-sha256.txt "%USERPROFILE%\MarshAVSigning\marsh-definition-private.pem" 1 dist\marsh-definitions.json allowlist-sha256.txt trusted-publisher-thumbprints.txt blocked-domains.txt
```

Host the resulting bundle over HTTPS and configure its URL under Tools → Signed security updates. Every bundle must have a valid Ed25519 signature, a current validity window, a higher sequence, bounded collections and valid normalized entries. Do not add broad publisher or clean-file allowlists without review.

## Install Marsh Web Protection in Chrome or Edge

The browser extension is packaged separately from the Windows installer. Download `MarshAntiVirus-Web-Protection-0.5.11.zip` from the successful GitHub Actions run, extract it, open `chrome://extensions` (Chrome) or `edge://extensions` (Edge), enable **Developer mode**, choose **Load unpacked**, and select the extracted `browser-extension` folder. The manifest version is 0.5.11. On first use, open the extension popup, grant access to the HTTPS signed-definitions host, and press **Enable updates and verify signed definitions**. The extension accepts only bundles signed by its pinned Ed25519 public key and enforces anti-rollback checks. It also performs bounded local page-content and script inspection, with heuristic warning/block decisions. It does not inspect every network response or downloaded file and is not comprehensive phishing or malware detection.

## Build the Windows installer

1. Generate and pin your own definition key as described above.
2. Double-click `build.bat` from the `marsh` folder.
3. The script compiles `MarshProtectionService.exe` and `MarshProtectionClient.exe`, installs dependencies, writes `package-lock.json` if missing, runs `npm audit --audit-level=moderate`, runs `npm test`, runs `npm run check`, and packages the x64 NSIS installer.
4. The expected output is `dist\MarshAntiVirus-Setup-0.5.11.exe`.

The first dependency install needs internet access. Keep the generated `package-lock.json` with your release source and use `npm ci` for later reproducible builds. A high/critical audit finding or registry failure stops the release build; do not bypass it for public distribution.

## Native service installation during setup

The 0.5.11 machine-wide NSIS installer requests administrator elevation and automatically runs the protected `resources\\native-service\\install-service.ps1` script after extracting the service binaries. It validates that the script and binaries are under the fixed Program Files resources directory, applies restrictive ACLs, registers or refreshes `MarshProtectionService` as `NT AUTHORITY\\LocalService`, configures restart recovery, starts it, and requires the authenticated native client to confirm the service is running with version 0.5.11.

If the service cannot start or fails its authenticated health check, setup displays a warning and completes the desktop installation. The existing scanner remains available and Authenticode uses its PowerShell fallback; the dashboard must continue to show the native service as disconnected. Check Windows Service Control Manager events before retrying the manual repair script:

1. Open `%ProgramFiles%\\MarshAntiVirus\\resources\\native-service`.
2. Right-click `install-service.bat` and choose **Run as administrator**.
3. Restart MarshAntiVirus and refresh the Native protection service status.

A normal desktop-app uninstall removes the service automatically. An application update preserves the service and refreshes its installed binaries. To remove only the service while keeping the app, run `uninstall-service.bat` as administrator.


## Native IPC security model

The service accepts only `MAV1 STATUS` and `MAV1 VERIFY_AUTHENTICODE <base64-path>`. It rejects remote pipe clients, uses a restrictive SDDL descriptor for SYSTEM, Administrators and interactive local users, binds the first pipe instance, bounds requests and file sizes, and times out incomplete operations. It has no command execution, quarantine, delete, process-kill or network-update endpoint.

The native client authenticates the pipe server by comparing `GetNamedPipeServerProcessId` with the running service PID obtained from SCM, verifies that the service is a dedicated own-process service, checks the SCM-registered binary path under protected Program Files, and confirms the SCM-configured LocalService account. It deliberately does not call `OpenProcess` on the LocalService process: interactive process-object ACLs can deny query access even when SCM and pipe identity agree. The installer applies read/execute-only ACLs to the service binaries for unprivileged users. The server binary is installed under Program Files with unprivileged users granted read/execute rather than write access. The desktop installer is machine-wide with a fixed Program Files destination; user-selectable install paths are disabled so the elevated service installer cannot be pointed at arbitrary user-writable binaries.

WinVerifyTrust is configured to use cached certificate revocation data and not fetch revocation URLs over the network. Consequently, a file can receive a non-trusted result if required revocation data is unavailable locally. Do not treat an unknown or failed status as a trusted publisher. Embedded signer thumbprint extraction is currently supported; catalog-signed files may not yield a thumbprint for allowlist matching.

## Tests and release evidence

Run:

```bat
npm test
npm run check
```

The regression suite tests the JavaScript engine, Electron safeStorage API compatibility, signed-definition handling, quarantine recovery and key rotation, bridge allowlists, native client protocol normalization, installer script contracts, and static properties of the C++ service source. Windows CI separately compiles the native C++ binaries and builds the NSIS installer, then checks that the service installer script and both native executables are present in the packaged resources. CI does not execute the installer or prove that the service starts on every target PC; the included PowerShell smoke test must still be run on each actual Windows device.

Windows CI compiles the native service and client and creates an unsigned NSIS installer. The service and installer binaries are unsigned unless you configure and use a legitimate Authenticode release certificate. A successful CI build does not replace live service startup testing on the target Windows devices, a malware detection benchmark, or an independent security review.

## Still outstanding

- Moving the scanner and real-time monitoring out of Electron into the service.
- Native `ReadDirectoryChangesW` and ETW process/file event consumers.
- Minifilter driver, AMSI provider, registry/scheduled-task/WMI persistence monitoring.
- YARA and expanded archive formats; NSRL ingestion; OSV/NVD software inventory.
- VSS snapshot/recovery orchestration, robust ransomware containment and offline WinPE recovery.
- WFP API integration and browser Native Messaging host.
- Production release signing, public definition distribution, independent detection benchmarking and external security audit.

Keep Microsoft Defender enabled and updated on both computers while Marsh is being developed and tested.


## 0.5.5 dashboard repair (carried forward)

This release corrects CSP hash-source quoting and explicit CSS grid placement for the bottom navigation. Dashboard metrics now load independently, and a refresh action reports partial backend failures instead of leaving all values stuck on placeholders.

## Build-toolchain security note (0.5.2 toolchain carried into 0.5.4)

This development package moves to `electron-builder@27.0.0-alpha.18` because the 0.5.1 stable v26 toolchain resolved vulnerable transitive versions of `tar`, `glob`, `minimatch` and `semver`. The package also pins `electron-winstaller@5.4.4` and overrides `@electron/rebuild`'s `node-gyp` to `^13.2.0`.

The v27 builder is a prerelease. It requires Node.js 22.12 or newer (the project's Node requirement already covers this) and uses the `fileOptions` configuration shape. This package has been migrated to that shape. Treat the result as a development/QA build only until the v27 builder reaches stable and the Windows installer is smoke-tested.

A fresh dependency lockfile must be generated on the Windows release machine. Do not copy the old 0.5.1 `package-lock.json`; delete it and `node_modules` before installing this version. The build gate now rejects moderate and higher npm audit findings.


## 0.5.4 test-isolation correction

The negative test for a missing Ed25519 public key now explicitly points to a deliberately nonexistent test-only key path. This keeps the fail-closed test independent of a developer's real `engine/trusted-definition-key.pem` file. Production key discovery and the public/private key pair are unchanged.
