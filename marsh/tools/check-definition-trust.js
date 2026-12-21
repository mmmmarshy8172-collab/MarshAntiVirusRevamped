#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const root = path.resolve(__dirname, '..');
const desktopPath = path.join(root, 'engine', 'trusted-definition-key.pem');
const browserPath = path.join(root, 'browser-extension', 'trusted-definition-key.pem');
function readPublicKey(file) {
  if (!fs.existsSync(file)) throw new Error(`Missing pinned public key: ${path.relative(root, file)}`);
  const key = crypto.createPublicKey(fs.readFileSync(file, 'utf8'));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error(`${path.relative(root, file)} must contain an Ed25519 public key.`);
  return key;
}
try {
  const desktop = readPublicKey(desktopPath);
  const browser = readPublicKey(browserPath);
  const desktopDer = desktop.export({ type: 'spki', format: 'der' });
  const browserDer = browser.export({ type: 'spki', format: 'der' });
  if (!desktopDer.equals(browserDer)) throw new Error('Desktop and browser-extension trusted definition public keys do not match.');
  const keyId = crypto.createHash('sha256').update(desktopDer).digest('hex').slice(0, 16);
  const expectedFeed = 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/';
  const store = fs.readFileSync(path.join(root, 'engine', 'store.js'), 'utf8');
  const background = fs.readFileSync(path.join(root, 'browser-extension', 'background.js'), 'utf8');
  const popup = fs.readFileSync(path.join(root, 'browser-extension', 'popup.js'), 'utf8');
  if (![store, background, popup].every(source => source.includes(expectedFeed))) throw new Error('The official definitions feed URL is not configured consistently in the desktop app and browser extension.');
  console.log(`Definition trust preflight passed. Shared Ed25519 key ID: ${keyId}`);
  console.log(`Default signed definitions feed: ${expectedFeed}`);
} catch (error) {
  console.error('Definition trust preflight failed:', error.message);
  process.exit(1);
}
