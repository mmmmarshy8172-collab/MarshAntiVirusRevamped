MarshAntiVirus browser-protection notes — updated for 0.5.6

Current contents
- Browser extension manifest version 0.5.6 matches the desktop package version.
- The extension pins the same Ed25519 public verification key as the desktop engine.
- Domain normalization handles trailing dots consistently with the desktop verifier.
- Certificate thumbprints are whitespace-normalized consistently before signature verification.
- Domain rules cover top-level navigation, subframes and the supported request types.
- Signed definitions refresh after extension installation/update, browser startup, and every 30 minutes.
- The popup displays the extension's actual manifest version, active rule counts, verified sequence and update status.
- Windows CI packages a separate MarshAntiVirus-Web-Protection-0.5.6.zip, extracts it again, and verifies its manifest and required files before uploading the artifact.

Install
1. Download the MarshAntiVirus-Web-Protection-0.5.6.zip artifact from the successful Windows CI run and extract it.
2. Open chrome://extensions or edge://extensions.
3. Enable Developer mode and choose Load unpacked.
4. Select the extracted folder containing manifest.json.
5. Open the Marsh Web Protection popup, grant the HTTPS feed-host permission, and choose “Enable updates and verify signed definitions”.

Testing
- Run npm test and npm run check from the marsh folder.
- CI also builds the Windows installer and independently validates the extension ZIP contents.
- A .invalid hostname is reserved and will naturally return DNS_PROBE_FINISHED_NXDOMAIN when no extension rule matches it. To test extension blocking, the exact test hostname must be present in blockedDomains in a valid, current signed bundle and the popup must report active rules. A successful Chrome/Edge DNR block normally appears as ERR_BLOCKED_BY_CLIENT, not an NXDOMAIN result. Use a separate development/test bundle; do not add fake domains to a production threat feed.

Scope
This is signed domain-list blocking. It does not inspect page content, scan downloads, or independently detect new phishing pages. It is not a replacement for Microsoft Defender.

Security warning
A private signing key uploaded to a chat should be treated as exposed. Rotate it locally before production use, update both pinned public keys, and sign a new bundle with the new private key. Keep the private key outside the repository, ZIP, installer, and Worker code.
