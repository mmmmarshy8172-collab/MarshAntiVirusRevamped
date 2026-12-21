'use strict';

// plist >=5.1.2 is ESM-only and exposes named parse/build exports.
// Electron packaging dependencies still use default imports from plist 3.x.
// Convert only those known build-tool imports to namespace imports at install
// time. No network requests are made and no runtime application code is changed.
const fs = require('node:fs');
const path = require('node:path');

const PACKAGES = ['app-builder-lib', '@electron/osx-sign', '@electron/universal'];
const DEFAULT_IMPORT = /(^[ \t]*import[ \t]+)([A-Za-z_$][\w$]*)([ \t]+from[ \t]+)(["'])plist\4([ \t]*;?)/gm;
const REMAINING_DEFAULT = /^[ \t]*import[ \t]+[A-Za-z_$][\w$]*[ \t]+from[ \t]+(["'])plist\1/m;
const NAMESPACE_IMPORT = /\bimport[ \t]+\*[ \t]+as[ \t]+[A-Za-z_$][\w$]*[ \t]+from[ \t]+(["'])plist\1/gm;
const COMMONJS_IMPORT = /\brequire\([ \t]*(["'])plist\1[ \t]*\)/;

function replaceDefaultPlistImports(source) {
  return source.replace(DEFAULT_IMPORT, (_match, prefix, binding, fromPart, quote, suffix) =>
    prefix + '* as ' + binding + fromPart + quote + 'plist' + quote + suffix);
}

function countMatches(source, pattern) {
  return [...source.matchAll(pattern)].length;
}

function findPackageRoot(entry, expectedName) {
  let current = path.dirname(entry);
  for (;;) {
    const manifest = path.join(current, 'package.json');
    if (fs.existsSync(manifest)) {
      try {
        const metadata = JSON.parse(fs.readFileSync(manifest, 'utf8'));
        if (metadata.name === expectedName) return { root: current, metadata };
      } catch {}
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  throw new Error('Could not resolve installed package root for ' + expectedName);
}

function walkJavaScript(directory, visit) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) walkJavaScript(fullPath, visit);
    else if (entry.isFile() && /\.(?:js|mjs)$/i.test(entry.name)) visit(fullPath);
  }
}

async function patchInstalledPackages() {
  const plistEntry = require.resolve('plist');
  const plistPackage = findPackageRoot(plistEntry, 'plist');
  if (plistPackage.metadata.version !== '5.1.2' || plistPackage.metadata.type !== 'module') {
    throw new Error('Expected patched ESM plist@5.1.2; found ' +
      plistPackage.metadata.version + ' (' + (plistPackage.metadata.type || 'commonjs') + ').');
  }
  const plistApi = await import('plist');
  if (typeof plistApi.parse !== 'function' || typeof plistApi.build !== 'function') {
    throw new Error('plist@5.1.2 does not expose the expected named parse/build API.');
  }

  const reports = [];
  for (const packageName of PACKAGES) {
    const entry = require.resolve(packageName);
    const packageInfo = findPackageRoot(entry, packageName);
    const dist = path.join(packageInfo.root, 'dist');
    if (!fs.existsSync(dist)) throw new Error('Missing dist directory for ' + packageName);
    let patched = 0;
    let namespaceImports = 0;
    walkJavaScript(dist, file => {
      const original = fs.readFileSync(file, 'utf8');
      const converted = replaceDefaultPlistImports(original);
      if (converted !== original) {
        patched += countMatches(original, DEFAULT_IMPORT);
        fs.writeFileSync(file, converted, 'utf8');
      }
      if (REMAINING_DEFAULT.test(converted)) {
        throw new Error('Unsupported default plist import remains in ' + file);
      }
      if (COMMONJS_IMPORT.test(converted)) {
        throw new Error('Unsupported CommonJS plist require remains in ' + file);
      }
      namespaceImports += countMatches(converted, NAMESPACE_IMPORT);
    });
    if (namespaceImports === 0) {
      throw new Error('No compatible plist namespace import was verified in ' + packageName);
    }
    reports.push(packageName + ': converted ' + patched + ' import(s)');
  }
  process.stdout.write('[Marsh] ' + reports.join('; ') + '; plist@5.1.2 API verified.\n');
}

if (require.main === module) {
  patchInstalledPackages().catch(error => {
    process.stderr.write('[Marsh] plist compatibility patch failed: ' +
      String(error && error.stack || error) + '\n');
    process.exitCode = 1;
  });
}

module.exports = { replaceDefaultPlistImports, patchInstalledPackages };
