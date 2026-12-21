MarshAntiVirus browser-protection patch

Contents
- Synchronizes browser-extension/trusted-definition-key.pem with the desktop engine's pinned public key.
- Expands domain blocking rules to cover all request types, not just main_frame/sub_frame.
- Refreshes signed definitions after the user saves the HTTPS feed URL and after extension install/update.
- Shows the actual number of active rules and whether the verified bundle contains any domains.
- Adds signing-key parity preflight to npm run check and adds regression assertions.
- Makes Recent Activity entries open a detail view showing the stored timestamp, event type, and full recorded detail.

Apply
1. Extract this patch into the project's marsh folder, preserving folder paths and allowing files to be replaced.
2. Keep the private signing key outside the project and out of any ZIP/repository/installer.
3. Run npm run check and npm test.
4. Rebuild the installer if you use the packaged app. Reload the unpacked browser extension in chrome://extensions or edge://extensions.
5. In the extension popup, save the HTTPS signed definitions URL again (and grant the host permission when prompted). Saving now triggers verification and rule installation automatically.

Testing note
A .invalid hostname is reserved and will naturally return DNS_PROBE_FINISHED_NXDOMAIN when no extension rule matches it. To test extension blocking, the exact test hostname must be present in blockedDomains in a valid, current signed bundle and the popup must report active rules. A successful Chrome/Edge DNR block normally appears as ERR_BLOCKED_BY_CLIENT, not an NXDOMAIN result. Do not add fake domains to a production threat feed; use a separate development/test bundle.

Scope
This is domain-list blocking. It does not yet inspect page content or independently detect new phishing pages. That requires a separately designed content-analysis feature with clear permissions and privacy controls.

Security warning
A private signing key uploaded to a chat should be treated as exposed. Rotate it locally before production use, update both pinned public keys, and sign a new bundle with the new private key. This patch only aligns the extension trust key with the current desktop key so the existing test bundle can be verified during development; do not treat that old key as a production secret.
