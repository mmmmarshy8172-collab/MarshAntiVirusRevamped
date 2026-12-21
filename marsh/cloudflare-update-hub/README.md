# Marsh update-hub Worker (GitHub Releases; no R2 required)

This Worker combines the existing signed-definitions feed with release assets stored in the private GitHub repository `mmmmarshy8172-collab/MarshAntiVirusRevamped`.

Routes:
- `/` and `/definitions/latest.json` proxy the existing signed definitions JSON unchanged.
- `/metadata/latest.json` returns metadata for the latest published GitHub release.
- `/source/<MarshAntiVirus-*.zip>` streams a matching source ZIP from the latest release.
- `/browser/<MarshAntiVirus-*.zip>` optionally streams a browser-extension ZIP from that release.
- `/releases/<MarshAntiVirus-*.exe|*.blockmap|*.yml|*.yaml|*.zip>` streams an approved release asset.

## Cloudflare configuration

No R2 bucket or paid storage product is used. Configure these non-secret Worker variables:
- Add a **Service Binding** named `DEFINITIONS_SERVICE` targeting the existing Worker `muddy-unit-9c45` (production environment). This avoids Cloudflare error 1042 when one Worker calls another Worker in the same account.
- `GITHUB_OWNER` = `mmmmarshy8172-collab`
- `GITHUB_REPO` = `MarshAntiVirusRevamped`

Add one encrypted Worker secret named `GITHUB_TOKEN`. Create a GitHub fine-grained personal access token restricted to this repository with **Contents: read-only** permission. Do not paste the token into this repository, the app, or a chat. Enter it only in Cloudflare's Worker Secrets interface. The Worker uses it only for GitHub's release metadata and release-asset API calls; it does not expose the token to clients.

The definitions proxy uses the `DEFINITIONS_SERVICE` binding; do not configure `DEFINITIONS_ORIGIN` for this version.

The Worker accepts only GET and OPTIONS. It never exposes a GitHub directory listing or an upload route. It only returns assets whose names match the Marsh release naming rules. GitHub's short-lived release-asset redirect is followed without forwarding the GitHub token to the asset host.

## Publishing

Create a published GitHub Release in the private repository and attach the source ZIP, Windows installer, and any update metadata as release assets. The Worker serves assets from the latest published, non-draft, non-prerelease release. The repository can remain private; users download through the Worker, which performs authenticated GitHub requests server-side.

The source ZIP and installer must be reviewed before attaching them. Never attach private signing keys, tokens, passwords, or other secrets.

See `../CLOUDFLARE_SETUP.md` for dashboard steps.
