# MarshAntiVirus Cloudflare update server (R2 + Worker)

This folder contains a read-only Cloudflare Worker that combines three download paths:

- `/definitions/latest.json` proxies the existing live, signed definitions Worker. The response body is passed through unchanged so its Ed25519 signature remains valid.
- `/source/<MarshAntiVirus-*.zip>` downloads a source ZIP stored in R2.
- `/releases/<file>` downloads an installer/release file stored in R2.
- `/browser/<file>.zip` optionally downloads a browser-extension ZIP stored in R2.
- `/metadata/latest.json` serves optional release information from R2.

The Worker does not compile source, sign definitions, or accept public uploads. Upload files through the Cloudflare R2 dashboard. Keep the R2 bucket private; the Worker accesses it using a private R2 binding.

## A. Create the private R2 bucket

1. Sign in to the Cloudflare dashboard.
2. Open **Storage & databases → R2 object storage** (the menu label may vary).
3. Choose **Create bucket**.
4. Name it exactly `marsh-updates` and create it.
5. Leave the bucket private. Do not enable the public `r2.dev` URL; the Worker will serve approved object paths.

Cloudflare's current dashboard upload flow is: R2 → select the bucket → **Upload** → choose files. Folders in R2 are object-key prefixes. For a folder, create a folder or upload an object with the appropriate key/prefix.

## B. Upload files to R2

Upload these objects using the exact object keys:

| Object key | File to upload |
|---|---|
| `source/MarshAntiVirus-0.5.6-Cloudflare-Source.zip` | The source ZIP made from this project (not the installer) |
| `releases/MarshAntiVirus-Setup-0.5.6.exe` | Your Windows installer after you build it on Windows |
| `releases/MarshAntiVirus-Setup-0.5.6.exe.blockmap` | The matching blockmap if Electron Builder creates one |
| `metadata/latest.json` | Optional release information; template is in `cloudflare-update-hub/metadata-latest.example.json` |

You can upload a different version later. Keep the filename and object key in sync. The Worker only serves allowlisted file-name patterns under these prefixes; it never exposes bucket listing.

The supplied source archive is small. The installer may be over 100 MB; Cloudflare recommends multipart/resumable upload for larger objects if a simple dashboard upload does not complete reliably.

## C. Create the update-hub Worker without replacing your existing definitions Worker

**Do not overwrite or delete** your existing Worker at `https://muddy-unit-9c45.mmmmarshy8172.workers.dev/`. The hub proxies that endpoint for definitions and serves source/release files from R2.

1. In the Cloudflare dashboard, open **Workers & Pages** and choose **Create** → **Worker**.
2. Name the new Worker `marsh-update-hub` (or another available name).
3. Create/deploy the starter Worker once, then open its **Edit code** view.
4. Replace the starter code with the complete contents of `cloudflare-update-hub/src/index.mjs` from this project, then deploy.
5. Open the new Worker → **Settings** → **Bindings** → **Add** → **R2 bucket**.
6. Set the variable/binding name to `MARSH_UPDATES`, select the bucket `marsh-updates`, and save.
7. Open **Settings → Variables and Secrets** (or the Worker's variables area). Add a plain-text variable named `DEFINITIONS_ORIGIN` with this value:
   `https://muddy-unit-9c45.mmmmarshy8172.workers.dev/`
8. Deploy/redeploy the Worker after adding the binding and variable. Ensure its `workers.dev` route is enabled.

The same binding and variable are documented in `cloudflare-update-hub/wrangler.jsonc` for a Wrangler-based deployment. If using the dashboard editor, configure the binding and variable in the dashboard as described above.

## D. Verify the new Worker

Copy the exact `workers.dev` URL shown by Cloudflare. Do not guess the account subdomain. Test these paths in a browser:

- `<NEW_WORKER_URL>/definitions/latest.json` — should display raw JSON with `format` equal to `marsh-definition-bundle-v1`.
- `<NEW_WORKER_URL>/source/MarshAntiVirus-0.5.6-Cloudflare-Source.zip` — should download the source ZIP.
- `<NEW_WORKER_URL>/releases/MarshAntiVirus-Setup-0.5.6.exe` — should download the installer after you upload it.

If a download returns `404`, check the exact R2 object key. If definitions return `502`, verify the old definitions Worker is still active and that `DEFINITIONS_ORIGIN` is exactly correct.

## E. Point Marsh at the hub

After the new Worker has been deployed, change the signed-definition URL in both places:

1. Marsh desktop app → **Tools** → **Signed security updates** → URL field → save the `/definitions/latest.json` URL and press **Update signed definitions**.
2. Chrome/Edge → Marsh Web Protection extension → popup → URL field → Save. Grant the host permission when prompted. The extension then verifies the bundle and installs its dynamic blocking rules.

The current source defaults to the original live feed URL so it remains usable before the hub exists. The new hub URL is unknown until Cloudflare deploys it, so enter the actual URL shown by Cloudflare.

## F. Important behavior and limitations

- The feed publisher can update the source JSON every minute. The Marsh desktop app checks at most every 15 minutes; the browser extension checks every 30 minutes and on startup/extension update. Manual refresh is available.
- The Worker only distributes definitions. It never signs them. The upstream definitions publisher must return the exact Ed25519-signed JSON bundle.
- The Worker is read-only: do not add public POST/PUT upload routes. Upload through the authenticated Cloudflare dashboard.
- Hosting a ZIP/installer does not automatically install it. This project currently includes the manual Windows build/release flow; a complete in-app application auto-updater is a separate feature and is not claimed here.
- The browser extension blocks domains present in a valid signed bundle. It does not yet inspect page contents or identify every new phishing page.
- This application is supplemental protection, not a Microsoft Defender replacement or a certified antivirus product. Keep Microsoft Defender enabled.

## G. Signing-key warning

A private signing key uploaded to a chat or included in a project ZIP must be treated as exposed. The project ZIP contains public verification keys only. Before any public release, generate a fresh Ed25519 key pair locally with `tools/generate-definition-keys.js`, pin the new public key in both app and extension, and have the trusted publishing process sign future bundles with the matching private key. Keep that private key out of the ZIP, Git, installer, R2 objects, and public Worker code. The old feed key should be for local compatibility testing only until rotation is completed.
