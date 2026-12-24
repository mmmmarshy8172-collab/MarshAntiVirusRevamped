# Marsh Web Protection 0.5.11 review build

Marsh Web Protection is the Chrome/Edge Manifest V3 companion extension. It verifies signed Ed25519 threat definitions and applies browser-native domain blocking. It also performs local, read-only inspection of page structure and inline script text to identify suspicious combinations such as obfuscated dynamic execution, deceptive credential forms, unsafe form destinations and hidden frames.

## Install (developer/unpacked)

1. Download the browser-extension folder from the current review branch or a verified Windows CI artifact.
2. In Chrome, open `chrome://extensions`; in Edge, open `edge://extensions`.
3. Enable **Developer mode** and choose **Load unpacked**.
4. Select the folder containing `manifest.json`.
5. Open the Marsh Web Protection popup and verify the signed definitions feed.

## Behavior and limits

- Manifest version: **0.5.11**, aligned with desktop package version.
- Signed definitions refresh at installation, browser startup, and every **30 minutes**.
- Only HTTPS feed URLs are accepted. Ed25519 signature, pinned key ID, validity-window, sequence anti-rollback, and same-sequence consistency checks are enforced.
- Up to **5,000** signed-domain rules cover top-level navigation, subframes and supported request types.
- Ongoing local page inspection starts after document load, then rechecks relevant DOM/text/attribute changes and single-page-app History API route changes. Mutation activity is coalesced into a scan every 750 ms at most, and scans do not overlap. It inspects bounded visible page text, link destinations/labels, form metadata, frame metadata, inline script text and a limited sample of external scripts in the top-level page. It never reads typed form values, passwords or cookies, and it does not upload page contents.
- Multiple independent high-confidence indicators (score 85/100 or higher across at least two evidence categories) trigger an automatic local block page. This decision runs in the extension and does not depend on Groq or remote threat feeds. Lower-confidence findings show a warning instead.
- The local score is a heuristic, not proof of maliciousness. The multi-signal threshold is deliberately conservative to reduce false positives; a site may still be missed or occasionally blocked incorrectly.
- This is near-real-time post-load inspection, not interception of every network request or a guarantee that scripts are inspected before execution. The extension cannot inspect every external script response, decrypted network response body, browser process memory, or downloaded file bytes. It is not a substitute for desktop file scanning, Windows Defender, or a system-wide pre-execution file filter.
- The blocked page's optional Groq hostname explanation receives only the hostname, never page contents, paths, query strings or credentials. Its output remains advisory. The live page snapshot stays local to the extension.

## Validation

The regression suite includes synthetic, harmless page snapshots for suspicious script and credential-form combinations, along with benign controls. Passing these tests validates the rules and packaging—not detection coverage against all live websites.

Keep Microsoft Defender enabled. This extension is supplemental protection, not a certified antivirus product.
