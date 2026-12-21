# 0.5.2 build-toolchain dependency remediation

## Why 0.5.1 did not change after `npm audit fix`

The 0.5.1 package pinned `electron-builder` to 26.18.0. Its dependency ranges resolved vulnerable transitive packages, and normal `npm audit fix` would not cross the upstream major-version ranges. The audit reported 13 findings: 1 high (`tar`) and 12 moderate (`glob`, `minimatch`, `semver` and their dependency paths).

## Changes in 0.5.2

- Pin `electron-builder` to `27.0.0-alpha.18`, whose upstream changelog requires `tar ^8.0.2`, moves the ASAR/minimatch chain to current major lines, and updates `semver` to `~7.8.6`.
- Pin `electron-winstaller` to `5.4.4` instead of 5.4.0, removing the old `@electron/asar` 3.x / `temp` dependency chain.
- Override `@electron/rebuild`'s nested `node-gyp` to `^13.2.0`, which uses `tar` 8.0.2 or later.
- Move `build.files` and `build.extraResources` to the Electron Builder v27 `build.fileOptions` object.
- Raise the build audit gate to moderate severity so remaining moderate advisories also stop the build.

## Important qualification

`electron-builder@27.0.0-alpha.18` is a prerelease, not a stable production release. This is a security-remediation development build to test the newer dependency chain. Node.js 22.12+ is required; Node.js 26 meets that requirement. CommonJS `require()` remains supported on Node.js 22.12+ according to the v27 migration documentation.

The source package does not contain a generated lockfile. On Windows, create a fresh lockfile with `npm install`, inspect `npm ls tar glob minimatch semver electron-builder electron-winstaller @electron/rebuild node-gyp`, then run `npm audit`. Do not use `npm audit fix --force`. Keep the generated lockfile with the release source after all tests pass.

No claim is made that the Windows installer builds successfully until the package is built and smoke-tested on the user's Windows 10 and Windows 11 computers.
