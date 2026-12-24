# MarshAntiVirus Cloudflare update server (Workers + private GitHub Releases; no R2)

This setup uses a Cloudflare Worker as a small authenticated download proxy for release assets in your private GitHub repository. It does not require R2 or a paid object-storage product.

## Routes

- `/definitions/latest.json` proxies the existing signed-definitions Worker unchanged. The response body is passed through, so its Ed25519 signature remains valid.
- `/metadata/latest.json` reports the latest published GitHub Release and its approved assets.
- `/source/<MarshAntiVirus-*.zip>` streams a source ZIP attached to the latest release.
- `/releases/<MarshAntiVirus-*.exe|*.blockmap|*.yml|*.yaml|*.zip>` streams an installer or another approved release asset.
- `/browser/<MarshAntiVirus-*.zip>` optionally streams a browser-extension ZIP, such as `MarshAntiVirus-Web-Protection-0.5.7.zip`.
- `/ai/site-assessment` accepts a JSON `POST` containing a validated public hostname and returns an optional advisory hostname-only explanation; `OPTIONS` is supported for browser preflight.

## A. Prepare GitHub

1. Keep `MarshAntiVirusRevamped` private.
2. Create a **fine-grained personal access token** restricted to this repository only.
3. Give it **Contents: read-only** permission. Do not grant write, workflow, administration, or organization permissions.
4. Copy the token once and keep it private. Do not paste it into ChatGPT, source files, the installer, GitHub, or release assets.
5. When ready to publish, create a GitHub Release and attach reviewed files named with the `MarshAntiVirus-` prefix, for example:
   - `MarshAntiVirus-0.5.7-Source.zip`
   - `MarshAntiVirus-Setup-0.5.7.exe`
   - `MarshAntiVirus-Web-Protection-0.5.7.zip` (the separately built Chrome/Edge extension package)
   - `MarshAntiVirus-Setup-0.5.7.exe.blockmap` (only if your build creates one)

Do not attach private signing keys, API tokens, passwords, or user data. Review the ZIP contents before publishing.

## B. Create the update-hub Worker

Do not overwrite or delete your existing definitions Worker at `https://muddy-unit-9c45.mmmmarshy8172.workers.dev/`.

1. In Cloudflare Dashboard, open **Workers & Pages** and choose **Create** → **Worker**.
2. Name the new Worker `marsh-update-hub`.
3. Deploy the starter Worker once, then open **Edit code**.
4. Replace the starter code with the complete contents of `cloudflare-update-hub/src/index.mjs` from this project and deploy.
5. Open the new Worker → **Settings** → **Variables and Secrets**.
6. Add these plain-text variables:

   | Variable | Value |
   |---|---|
   | `DEFINITIONS_ORIGIN` | `https://muddy-unit-9c45.mmmmarshy8172.workers.dev/` |
   | `GITHUB_OWNER` | `mmmmarshy8172-collab` |
   | `GITHUB_REPO` | `MarshAntiVirusRevamped` |

7. Add an encrypted **Secret** named `GITHUB_TOKEN` and paste the fine-grained read-only token into the secret value field. Save and redeploy.
8. Keep the Worker's `workers.dev` route enabled. **No R2 bucket or binding is required.**

The same non-secret variables are in `cloudflare-update-hub/wrangler.jsonc`. Do not put `GITHUB_TOKEN` in that file.

## C. Verify the Worker

Copy the exact `workers.dev` URL shown by Cloudflare. Do not guess the account subdomain. Open these paths:

- `<NEW_WORKER_URL>/definitions/latest.json` — should show JSON with `format` equal to `marsh-definition-bundle-v1`.
- `<NEW_WORKER_URL>/metadata/latest.json` — should show the latest published release tag and attached assets.
- `<NEW_WORKER_URL>/source/MarshAntiVirus-0.5.7-Source.zip` — should download the source ZIP if that exact asset is attached to the latest release.
- `<NEW_WORKER_URL>/releases/MarshAntiVirus-Setup-0.5.7.exe` — should download the installer if attached to that release.

If metadata or downloads return `503`, check that the `GITHUB_TOKEN` Worker secret exists. If they return `502`, check the token's repository selection and **Contents: read-only** permission. If a file returns `404`, check the exact asset name and confirm it is attached to a **published** release (not a draft or prerelease).

## D. Point Marsh at the definitions endpoint

After deployment, enter the exact `<NEW_WORKER_URL>/definitions/latest.json` address in both places:

1. Marsh desktop app → **Tools** → **Signed security updates** → URL field → save and press **Update signed definitions**.
2. Chrome/Edge → Marsh Web Protection extension → popup → URL field → Save. Grant the host permission when prompted.

The current source defaults to your original live feed URL until you configure the new hub URL.

## E. Update behavior and limitations

- The feed publisher may update its source JSON every minute. The desktop client checks every 15 minutes; the browser extension checks every 30 minutes and at startup/extension update. Manual refresh is available.
- The Worker only distributes definitions. It never signs or modifies them. The upstream feed must return the exact signed JSON bundle.
- The Worker has no public upload method. Publish assets through GitHub Releases using your authenticated account.
- Hosting a ZIP or installer does not automatically install it. The current application has no complete in-app application auto-updater; releases are downloadable through the Worker only.
- The browser extension is version 0.5.7 and blocks domains in a valid signed bundle. It refreshes the feed every 30 minutes and on browser startup/extension installation. It does not yet perform complete webpage-content phishing analysis.
- This is supplemental protection, not a certified antivirus replacement. Keep Microsoft Defender enabled.

## F. Signing-key warning

A private signing key uploaded to a chat or included in a project ZIP must be treated as exposed. The repository should contain public verification keys only. Before any public release, generate a fresh Ed25519 key pair locally, pin the new public key in both app and extension, and sign future bundles with the matching private key. Keep that private key out of the ZIP, Git, installer, Cloudflare Worker code, Worker variables, and release assets. The GitHub token is a separate credential and belongs only in the encrypted Cloudflare Worker Secret named `GITHUB_TOKEN`.
