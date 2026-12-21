#!/usr/bin/env node
'use strict';
// Release preflight: the desktop engine and browser extension must pin the same
// Ed25519 public key, and private signing material must never ship in the tree.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const root = path.resolve(__dirname, '..');
const keyFiles = [
  path.join(root, 'engine', 'trusted-definition-key.pem'),
  path.join(root, 'browser-extension', 'trusted-definition-key.pem')
];
function readPublic(file) {
  const pem = fs.readFileSync(file, 'utf8');
  const key = crypto.createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error(`${file} is not an Ed25519 public key.`);
  return { pem, der: key.export({ type: 'spki', format: 'der' }) };
}
function walk(directory) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue;
    const full = path.join(directory, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) { walk(full); continue; }
    const lower = entry.name.toLowerCase();
    if (/\.(?:pfx|p12|p7b|p7c)$/.test(lower) || /(?:private|signing-secret).*\.pem$/.test(lower) || lower.endsWith('.private.pem')) {
      throw new Error(`Private signing material or certificate container must not be packaged: ${path.relative(root, full)}`);
    }
    if (lower.endsWith('.pem')) {
      const head = fs.readFileSync(full, 'utf8').slice(0, 160);
      if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(head)) {
        throw new Error(`Private key detected in source tree: ${path.relative(root, full)}`);
      }
    }
  }
}
try {
  const a = readPublic(keyFiles[0]);
  const b = readPublic(keyFiles[1]);
  if (!a.der.equals(b.der)) throw new Error('Desktop and browser extension definition public keys do not match.');
  walk(root);
  const keyId = crypto.createHash('sha256').update(a.der).digest('hex').slice(0, 16);
  console.log(`Definition trust key verified (Ed25519 key ID ${keyId}).`);
  console.log('Desktop and browser extension pin the same public key; no private signing material was found in the package tree.');
} catch (error) {
  console.error('Release signing preflight failed:', error.message);
  process.exitCode = 1;
}
