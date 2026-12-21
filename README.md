# MarshAntiVirus Revamped

Private development repository for MarshAntiVirus.

## Project source

The current source snapshot should be uploaded from the reviewed archive:
`MarshAntiVirus-0.5.7-Cloudflare-Source.zip`

Before extracting or committing source files, keep these out of Git:
- Private signing keys (`private.pem`, `*.key`, private-key PEM files)
- API credentials, access tokens, passwords, and local secret files
- Build output (`dist/`, `node_modules/`, native build folders)

Public verification keys may be committed. Private signing keys must remain outside the repository and outside installers.

## Update architecture

- Signed threat definitions are served by the Marsh Cloudflare Worker.
- The desktop application and browser extension independently verify the Ed25519 signature.
- The definition URL currently configured for development is:
  `https://muddy-unit-9c45.mmmmarshy8172.workers.dev/`
- The Worker is an update transport, not a trust authority. A downloaded key must never become trusted merely because the Worker publishes it.

## Browser extension

The browser extension is maintained in `marsh/browser-extension` and is versioned with the desktop app. The 0.5.7 Windows CI workflow produces a separate `MarshAntiVirus-Web-Protection-0.5.7.zip` artifact for Chrome and Edge unpacked installation. It independently verifies signed definitions and provides domain-list blocking only; it is not full webpage phishing analysis.

## Development

Build and test on a Windows development machine with the supported Node.js, Visual Studio C++ build tools, CMake, and Windows SDK installed.

Do not publish an installer until:
1. The signing key has been rotated (the previous private key was exposed during development).
2. The matching public verification key is updated in both the desktop engine and browser extension.
3. Signed definition download and browser blocking have been tested on a clean Windows installation.
4. Native service startup and uninstall/rollback have been tested.

## Security

Report security issues privately to the repository owner. Do not commit secrets or user data.
