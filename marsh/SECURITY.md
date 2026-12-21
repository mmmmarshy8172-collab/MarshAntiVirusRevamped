# Security policy

## Status

MarshAntiVirus is experimental software. It has not undergone an independent security audit, antivirus certification, or a public vulnerability-disclosure program review. Do not use it as your only endpoint protection.

## Reporting a vulnerability

A dedicated security contact and coordinated disclosure mailbox have not yet been configured. Before public distribution, the project owner should publish a monitored security contact, define a response SLA, and provide a method for reporting vulnerabilities without public disclosure. Do not include malware samples, passwords, API keys, or personal data in public issue reports.

## Supported releases

Only the most recent locally built release is intended for testing. No automatic signed application update service is provided by this project yet.

## Release security controls

- Pin direct build dependencies and retain `package-lock.json`.
- Run `npm ci`, `npm audit --audit-level=high`, `npm test`, and the syntax preflight before release.
- Keep Ed25519 definition-signing private keys offline and outside source/package directories.
- Sign the definition bundle and increase its sequence number for each release.
- Use a separate Authenticode code-signing certificate for Windows binaries; never place it in the source archive.
- Review all allowlist hashes and publisher thumbprints before signing.
- Perform independent static analysis, dynamic testing, false-positive testing, and malware-detection benchmarking before making efficacy claims.
