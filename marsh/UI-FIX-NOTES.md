# MarshAntiVirus 0.5.5 — Dashboard UI repair

## Symptoms addressed
- Dashboard cards rendered but the generated navigation controls did not appear.
- The bottom navigation could be placed in the wrong grid row because CSS `order` does not reorder CSS Grid items.
- Dashboard values could remain as placeholders if a single IPC request failed.
- A missing preload bridge could leave the UI in an indefinite loading state without a visible diagnostic.

## Changes
1. Quote the inline-script CSP hash source correctly (`'sha256-…'`). The CSP hash is computed from the actual inline initializer and verified by the regression suite.
2. Explicitly place `main` in grid row 1 and the navigation bar in grid row 2. Reserve a fixed bottom row for navigation.
3. Load dashboard statistics, activity, settings and quarantine status independently with `Promise.allSettled` so one failure cannot prevent unrelated values from loading.
4. Add an in-dashboard Refresh action and a clear partial-data status indicator.
5. Add a preload-bridge failure message instead of returning silently when `window.marsh` is unavailable.
6. Add an explicit `quar:status` preload allowlist entry.

## Verification
- `npm test`: 155 regression checks passed.
- `npm run check`: passed, including native service static package checks.
- Dashboard inline CSP hash was recalculated and verified.
- ZIP integrity and post-extraction tests are included in the release preparation.

## Not verified here
- A live Electron GUI launch on Windows 10/11.
- A new installer build or runtime test of the native service.
- The prior npm audit findings in the Electron Builder dependency tree. They must still be resolved before a public release; do not use `npm audit fix --force` as a shortcut.
