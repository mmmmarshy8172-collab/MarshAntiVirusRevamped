# Marsh Web Protection 0.5.8

Marsh Web Protection is the Chrome/Edge Manifest V3 browser extension bundled with MarshAntiVirus 0.5.8. It installs blocking rules only from a definition bundle whose Ed25519 signature verifies against the public key pinned in `trusted-definition-key.pem`.

## Install (developer/unpacked)

1. Download the `MarshAntiVirus-Web-Protection-0.5.8.zip` artifact from the successful **MarshAntiVirus Windows CI** GitHub Actions run, then extract it.
2. In Chrome, open `chrome://extensions`; in Edge, open `edge://extensions`.
3. Enable **Developer mode** and choose **Load unpacked**.
4. Select the extracted folder containing `manifest.json`.
5. Open the Marsh Web Protection popup. Grant the requested HTTPS host permission, then select **Enable updates and verify signed definitions**. The extension will retain the last valid rules if a later feed refresh fails.

## Behavior and limits

- Manifest version: **0.5.8** (kept in sync with the desktop `package.json` version by regression tests).
- Signed definitions refresh at installation, browser startup, and every **30 minutes**. A manual refresh is available in the popup.
- Only HTTPS feed URLs are accepted. The extension requests optional host permission from the popup after a user gesture.
- Ed25519 signature verification, pinned key ID validation, validity-window checks, sequence anti-rollback, and same-sequence content consistency checks are enforced before changing rules.
- The extension installs up to **5,000** domain rules. Each rule covers top-level navigation, subframes, and supported request types. Larger signed domain lists are rejected instead of being silently truncated.
- Domain names are normalized (including trailing dots) before rule creation. Certificate thumbprints are normalized before canonical signature verification.
- The extension redirects visits to domains in the signed bundle to a packaged Marsh-branded **Website blocked** warning page. It does not inspect page text, identify every phishing page, scan downloads, or replace Microsoft Defender. The blocked page can request an optional Groq-powered hostname-only explanation through the Marsh Cloudflare Worker. The AI receives only the hostname (not page contents, URL paths, query strings, or credentials); its result is advisory and never changes a signed block. Configure `GROQ_API_KEY` as a Cloudflare Worker secret and an `AI_RATE_LIMITER` rate-limiting binding before enabling the endpoint. Never commit the Groq key to GitHub or package it in the extension.

## Permissions

- `declarativeNetRequest`: apply domain blocking rules.
- `storage`: store the feed URL, last verified status, and anti-rollback metadata.
- `alarms`: schedule periodic feed refreshes.
- Optional `https://*/*` host access: connect to the user-selected HTTPS definitions host.

## Validation

The repository regression suite checks manifest/package version alignment, pinned public-key equality with the desktop app, domain and thumbprint normalization, navigation rule coverage, the 5,000-rule limit, and the 30-minute refresh schedule. Windows CI additionally packages the extension ZIP, extracts it again, and verifies the manifest and required files before uploading the artifact.

Keep Microsoft Defender enabled. This extension is supplemental browser domain blocking, not a certified antivirus product.
