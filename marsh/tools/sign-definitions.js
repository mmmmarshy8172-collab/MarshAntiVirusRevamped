#!/usr/bin/env node
'use strict';
// Create a canonical Ed25519-signed Marsh definition bundle from curated text files.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const defs = require('../engine/defs');
function readLines(file, re, label, transform = x => x.toLowerCase()) {
  if (!file) return [];
  const values = new Set();
  for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const value = raw.trim();
    if (!value || value.startsWith('#')) continue;
    if (!re.test(value)) throw new Error(`${label} contains an invalid entry: ${value.slice(0, 100)}`);
    values.add(transform(value));
  }
  return [...values].sort();
}
const [hashFile, privateFile, sequenceText, outputFile, allowHashFile, publisherFile, domainFile] = process.argv.slice(2);
if (!hashFile || !privateFile || !sequenceText || !outputFile) {
  console.error('Usage: node tools/sign-definitions.js <malware-sha256.txt> <private.pem> <sequence> <output.json> [allowlist-sha256.txt] [publisher-thumbprints.txt] [blocked-domains.txt]');
  process.exit(2);
}
try {
  const projectRoot = path.resolve(__dirname, '..');
  const privatePath = fs.realpathSync(privateFile);
  if (privatePath === projectRoot || privatePath.startsWith(projectRoot + path.sep)) throw new Error('Keep the private definition-signing key outside the source project.');
  const privateKey = crypto.createPrivateKey(fs.readFileSync(privatePath));
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Private key must be Ed25519.');
  const publicKey = crypto.createPublicKey(privateKey);
  const keyId = defs.keyIdFor(publicKey);
  const sequence = Number(sequenceText);
  if (!Number.isSafeInteger(sequence) || sequence < 1) throw new Error('Sequence must be a positive integer and must increase for each release.');
  const hashes = readLines(hashFile, /^[a-f0-9]{64}$/i, 'Malware hash');
  const allowlistHashes = readLines(allowHashFile, /^[a-f0-9]{64}$/i, 'Allowlist hash');
  const trustedPublisherThumbprints = readLines(publisherFile, /^[a-f0-9]{40,128}$/i, 'Publisher thumbprint', x => x.replace(/\s+/g, '').toUpperCase());
  const blockedDomains = readLines(domainFile, /^[a-z0-9.-]+$/i, 'Blocked domain', x => x.toLowerCase());
  const now = Date.now();
  const payload = defs.canonicalPayload({
    format: defs.FORMAT, keyId, sequence, issuedAt: now,
    expiresAt: now + 7 * 24 * 60 * 60 * 1000,
    hashes, allowlistHashes, trustedPublisherThumbprints, blockedDomains
  });
  const signature = crypto.sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString('base64');
  const bundle = { ...payload, signature };
  const output = path.resolve(outputFile);
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, JSON.stringify(bundle, null, 2) + '\n', { flag: 'wx' });
  console.log(`Signed bundle created: ${output}`);
  console.log(`Key ID: ${keyId}; sequence: ${sequence}; malware hashes: ${hashes.length}; allowlist hashes: ${allowlistHashes.length}; publishers: ${trustedPublisherThumbprints.length}; blocked domains: ${blockedDomains.length}`);
  console.log('Bundle expires in 7 days. Re-sign with a higher sequence for each update.');
} catch (error) {
  console.error('Could not create signed definitions:', error.message);
  process.exit(1);
}
