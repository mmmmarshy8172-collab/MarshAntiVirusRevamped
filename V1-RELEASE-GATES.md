# MarshAntiVirus V1 release gates

This document defines evidence required before V1 can be described as a reliable Windows security product. A compiled installer is not proof that protection works. Keep Microsoft Defender enabled until every applicable gate has passed independent testing.

## Release policy

- Never mark a feature "Yes" solely because a toggle, UI card, service, or watcher exists.
- Report unavailable, partial, degraded, and unknown states explicitly.
- Do not automatically quarantine files based only on heuristic scores, reputation counts, filenames, or unsigned status.
- Use inert fixtures and the EICAR test file for repeatable tests. Do not use live malware.
- Do not install an experimental kernel driver on a production computer. Driver work requires code review, signing, compatibility testing, crash testing, and a disposable VM snapshot.

## Required gates

### 1. Real-time file protection
Current volume-root `fs.watch` monitoring is best-effort user-mode observation and is not pre-execution interception.

Before claiming system-wide real-time protection:
- Define the supported Windows versions and filesystems.
- Implement an appropriately reviewed Windows-native interception architecture, or clearly scope the product to user-mode observation.
- Demonstrate coverage for local fixed and removable volumes, including nested directories, rename/move operations, rapid writes, large files, access-denied paths, removable-media changes, and watcher/service restarts.
- Detect and surface dropped events, queue saturation, watcher loss, inspection timeouts, and scan errors.
- Prove that file inspection completes before any claimed enforcement action.
- Test CPU, memory, disk I/O, boot, sleep/resume, and shutdown behavior.

### 2. Quarantine
- Quarantine only a verified exact definition match or a separately validated high-confidence verdict.
- Verify file identity and hash immediately before moving it to avoid path-replacement races.
- Preserve metadata needed for safe restore.
- Verify encrypted storage integrity and key-loss behavior.
- Test locked files, permission failures, duplicate names, interrupted operations, disk-full conditions, and restore collisions.
- Keep the original file untouched when quarantine cannot be completed.

### 3. Browser and scam protection
- Inspect page text, forms, links, inline scripts, and eligible external scripts within explicit size/time/request budgets.
- Treat static pattern matches as indicators, not proof of malicious intent.
- Restrict external-script retrieval to safe HTTPS destinations; reject private/local addresses, credential-bearing URLs, unsafe redirects, and oversized responses.
- Never send page contents, form values, cookies, or credentials to reputation services.
- Known-good domain exclusions may suppress typo warnings only; they must not bypass page inspection.
- Test legitimate complex websites, compromised-page simulations using inert fixtures, deceptive links, IDN/punycode, brand impersonation, cross-origin credential exfiltration patterns, and false-positive rates.
- Clearly distinguish warning, review, and block decisions.

### 4. Ransomware protection
- Canary alerts alone do not count as prevention.
- Define a safe containment model and test it using inert file-operation simulations.
- Validate detection latency, false positives, protected-folder coverage, and behavior during high-volume legitimate workloads.
- Do not terminate or suspend processes based on a single heuristic.
- Provide a recovery plan and clearly state that recovery is not guaranteed.

### 5. Advanced firewall
- Define a Marsh policy and management layer over Windows Filtering Platform.
- Default to safe, recoverable policy changes; do not unexpectedly cut off system or management connectivity.
- Support auditable per-application and network policies, rule provenance, rollback, and clear conflict handling with Windows Firewall.
- Test IPv4/IPv6, DNS, loopback, VPN interfaces, network changes, service restart, and policy rollback.
- Do not claim an independent packet-filtering engine unless Marsh actually owns and validates that enforcement component.

### 6. Scam protection
- Test phishing, impersonation, misleading links, fake support prompts, and suspicious payment/credential collection indicators.
- Require multiple independent signals for high-impact blocks.
- Maintain a measurable false-positive test corpus and a clear override/reporting path.

### 7. Build and release
- Run the complete Windows CI pipeline on the exact release commit.
- Require all regression, native compilation, security/source checks, dependency audit, installer packaging, packaged-resource validation, and extension packaging jobs to pass.
- Install and upgrade the produced artifact in a clean disposable Windows VM.
- Verify Authenticode signatures, file hashes, service installation/removal, permissions, uninstall behavior, and rollback.
- Publish a release only after artifact and version metadata agree.

## Current known limitations

- Volume monitoring uses user-mode `fs.watch`; it is not guaranteed system-wide interception or pre-execution enforcement.
- Automatic quarantine is limited to exact SHA-256 definition matches; heuristic and third-party reputation findings remain advisory.
- Ransomware monitoring uses decoys and file-change indicators; it is not verified containment or recovery.
- Browser inspection is heuristic and bounded; it cannot prove arbitrary JavaScript intent.
- Windows Firewall integration is not yet evidence of an independent advanced firewall engine.
- A successful CI run validates the tested build pipeline, not antivirus detection effectiveness.

## Release decision template

For each gate, record: implementation commit, supported OS/build, test environment, exact test corpus, pass/fail results, known gaps, performance impact, reviewer, and date. A gate remains **not passed** until evidence is attached.
