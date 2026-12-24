# Marsh update-hub Worker (GitHub Releases; no R2 required)

This Worker combines the existing signed-definitions feed with release assets stored in the private GitHub repository `mmmmarshy8172-collab/MarshAntiVirusRevamped`.

Routes:
- `/` and `/definitions/latest.json` proxy the existing signed definitions JSON unchanged.
- `/metadata/latest.json` returns metadata for the latest published GitHub release.
- `/source/<MarshAntiVirus-*.zip>` streams a matching source ZIP from the latest release.
- `/browser/<MarshAntiVirus-*.zip>` optionally streams a browser-extension ZIP from that release.
- `/releases/<MarshAntiVirus-*.exe|*.blockmap|*.yml|*.yaml|*.zip>` streams an approved release asset.
- `/ai/site-assessment` accepts a JSON `POST` containing only a validated public hostname and returns an advisory hostname-only assessment. `OPTIONS` is supported for browser preflight; other methods are rejected.

## Cloudflare configuration

No R2 bucket or paid storage product is used. Configure these non-secret Worker variables:
- Add a **Service Binding** named `DEFINITIONS_SERVICE` targeting the existing Worker `muddy-unit-9c45` (production environment). This avoids Cloudflare error 1042 when one Worker calls another Worker in the same account.
- `GITHUB_OWNER` = `mmmmarshy8172-collab`
- `GITHUB_REPO` = `MarshAntiVirusRevamped`

Add one encrypted Worker secret named `GITHUB_TOKEN`. Create a GitHub fine-grained personal access token restricted to this repository with **Contents: read-only** permission. Do not paste the token into this repository, the app, or a chat. Enter it only in Cloudflare's Worker Secrets interface. The Worker uses it only for GitHub's release metadata and release-asset API calls; it does not expose the token to clients.

The definitions proxy uses the `DEFINITIONS_SERVICE` binding; do not configure `DEFINITIONS_ORIGIN` for this version.

The definitions, metadata, and release-asset routes accept GET and OPTIONS. The AI hostname-assessment route accepts POST and OPTIONS only. All other methods are rejected. The Worker never exposes a GitHub directory listing or an upload route. It only returns assets whose names match the Marsh release naming rules. GitHub's short-lived release-asset redirect is followed without forwarding the GitHub token to the asset host.

## Publishing

Create a published GitHub Release in the private repository and attach the source ZIP, Windows installer, and any update metadata as release assets. The Worker serves assets from the latest published, non-draft, non-prerelease release. The repository can remain private; users download through the Worker, which performs authenticated GitHub requests server-side.

The source ZIP and installer must be reviewed before attaching them. Never attach private signing keys, tokens, passwords, or other secrets.

See `../CLOUDFLARE_SETUP.md` for dashboard steps.

## Optional Groq AI domain explanations

The browser block page can request a hostname-only explanation from the `/ai/site-assessment` endpoint. The endpoint sends only a validated hostname to Groq; it does not fetch the blocked website or send URL paths, query strings, page contents, or credentials. The AI result is advisory and never changes the signed domain-blocking rules.

Before enabling this endpoint in the Cloudflare dashboard:

1. Open **Workers & Pages → marsh-update-hub → Settings → Variables and Secrets**.
2. Add a secret named `GROQ_API_KEY` containing the Groq API key. Never put this key in GitHub source, a GitHub Actions variable, the extension, or a desktop app.
3. The `AI_RATE_LIMITER` binding is defined in `wrangler.jsonc` (10 requests per 60 seconds, per IP, per Cloudflare location). Cloudflare's Workers rate-limit binding is configured through Wrangler, not the dashboard. The namespace ID `862741` must be unique in your Cloudflare account; if you already use it, replace it with another unused positive integer.
4. Optionally add a text variable named `GROQ_MODEL` with a model ID currently enabled for your Groq account. If omitted, the Worker uses `llama-3.3-70b-versatile`.
5. From the `marsh/cloudflare-update-hub` directory, deploy using Wrangler so the rate-limit binding is provisioned. Keep the existing `DEFINITIONS_SERVICE` binding configured for `muddy-unit-9c45` in the deployed Worker. Existing Worker secrets such as `GITHUB_TOKEN` should remain configured; confirm they are still present after deployment.

The extension sends `POST` with `Content-Type: application/json` to `/ai/site-assessment`. If a browser reports HTTP 405, check the response `Allow` header: `GET, OPTIONS` indicates that an older GET-only Worker version is still deployed. Redeploy the current source from this directory with Wrangler, then retest the extension. The route in `src/index.mjs` explicitly accepts POST.

The endpoint intentionally returns HTTP 503 when the API key or rate-limiting binding is missing. It returns 429 when the limit is reached. The extension keeps the original Marsh block active if Groq is unavailable. The hostname may be visible to Groq as part of the assessment request; users should be informed of this third-party processing.

