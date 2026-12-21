# Marsh update-hub Worker

Deploy this Worker separately from the existing signed-definitions Worker. It proxies the existing JSON feed unchanged at `/` and `/definitions/latest.json`, while serving source/release files from a private R2 bucket.

Required binding:
- `MARSH_UPDATES` → R2 bucket `marsh-updates`

Required variable:
- `DEFINITIONS_ORIGIN` → `https://muddy-unit-9c45.mmmmarshy8172.workers.dev/`

The Worker only allows GET/OPTIONS, does not expose bucket listing, and does not accept uploads. Upload objects in the Cloudflare R2 dashboard.

See `../CLOUDFLARE_SETUP.md` for the full dashboard walkthrough.
