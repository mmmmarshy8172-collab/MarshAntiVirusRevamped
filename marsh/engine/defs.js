"use strict";
// Ed25519-authenticated threat definitions. Unsigned network feeds are never
// promoted into the trusted malware-signature or allowlist sets.
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');

const FORMAT = 'marsh-definition-bundle-v1';
const MAX_BUNDLE_BYTES = 30 * 1024 * 1024;
const MAX_HASHES = 500000;
const MAX_DOMAINS = 50000;
const MAX_PUBLISHERS = 5000;
const MAX_BUNDLE_LIFETIME_MS = 366 * 24 * 60 * 60 * 1000;
const FUTURE_CLOCK_SKEW_MS = 5 * 60 * 1000;
const HASH_RE = /^[a-f0-9]{64}$/i;
const THUMB_RE = /^[a-f0-9]{40,128}$/i;

let dir = null;
let publicKeyPem = '';
let malwareHashes = new Set();
let allowHashes = new Set();
let publisherThumbprints = new Set();
let blockedDomains = new Set();
let metadata = { sequence: 0, keyId: '', issuedAt: 0, expiresAt: 0 };
let highestSequence = 0;
let acceptedKeyId = '';
let rollbackStateInvalid = false;
let state = { keyConfigured: false, loaded: false, error: 'Definition signing key is not configured.' };

function normalizeList(input, regex, max, label, transform = x => x.toLowerCase()) {
  if (!Array.isArray(input) || input.length > max) throw new Error(`${label} must be an array within the configured limit.`);
  const out = [...new Set(input.map(value => {
    if (typeof value !== 'string' || !regex.test(value.trim())) throw new Error(`${label} contains an invalid value.`);
    return transform(value.trim());
  }))].sort();
  return out;
}
function validDomain(value) {
  const domain = String(value || '').trim().toLowerCase().replace(/\.$/, '');
  if (!domain || domain.length > 253 || domain === 'localhost' || domain.endsWith('.local') || domain.endsWith('.internal')) return false;
  const parts = domain.split('.');
  return parts.length >= 2 && parts.every(part => part.length > 0 && part.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(part)) && /^[a-z]{2,63}$/.test(parts[parts.length - 1]);
}
function canonicalPayload(bundle) {
  const payload = {
    format: FORMAT,
    keyId: String(bundle.keyId || ''),
    sequence: Number(bundle.sequence),
    issuedAt: Number(bundle.issuedAt),
    expiresAt: Number(bundle.expiresAt),
    hashes: normalizeList(bundle.hashes || [], HASH_RE, MAX_HASHES, 'hashes'),
    allowlistHashes: normalizeList(bundle.allowlistHashes || [], HASH_RE, MAX_HASHES, 'allowlistHashes'),
    trustedPublisherThumbprints: normalizeList(bundle.trustedPublisherThumbprints || [], THUMB_RE, MAX_PUBLISHERS, 'trustedPublisherThumbprints', x => x.replace(/\s+/g, '').toUpperCase()),
    blockedDomains: normalizeList(bundle.blockedDomains || [], /^[a-z0-9.-]+$/i, MAX_DOMAINS, 'blockedDomains', x => x.toLowerCase().replace(/\.$/, ''))
  };
  if (payload.blockedDomains.some(domain => !validDomain(domain))) throw new Error('blockedDomains contains an invalid domain.');
  if (!Number.isSafeInteger(payload.sequence) || payload.sequence < 1) throw new Error('Definition sequence must be a positive safe integer.');
  if (!Number.isSafeInteger(payload.issuedAt) || !Number.isSafeInteger(payload.expiresAt)) throw new Error('Definition timestamps must be integer milliseconds.');
  if (payload.expiresAt <= payload.issuedAt || payload.expiresAt - payload.issuedAt > MAX_BUNDLE_LIFETIME_MS) throw new Error('Definition validity period is invalid or too long.');
  if (!/^[a-f0-9]{16}$/i.test(payload.keyId)) throw new Error('Definition key ID is invalid.');
  return payload;
}
function keyIdFor(publicKey) {
  const key = publicKey && publicKey.type === 'public' ? publicKey : crypto.createPublicKey(publicKey);
  return crypto.createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
}
function verifyBundle(input, options = {}) {
  const raw = typeof input === 'string' ? input : JSON.stringify(input);
  if (Buffer.byteLength(raw, 'utf8') > MAX_BUNDLE_BYTES) throw new Error('Signed definition bundle is too large.');
  let bundle;
  try { bundle = JSON.parse(raw); } catch { throw new Error('Signed definition bundle is not valid JSON.'); }
  if (!bundle || typeof bundle !== 'object' || bundle.format !== FORMAT || typeof bundle.signature !== 'string') throw new Error('Definition bundle format or signature is missing.');
  const key = options.publicKeyPem || publicKeyPem;
  if (!key) throw new Error('No trusted Ed25519 definition public key is configured. Generate a key pair and pin the public key before updating definitions.');
  let payload;
  try { payload = canonicalPayload(bundle); } catch (error) { throw error; }
  if (payload.keyId !== keyIdFor(key)) throw new Error('Definition bundle was signed by an untrusted key.');
  const signature = Buffer.from(bundle.signature, 'base64');
  if (signature.length !== 64 || signature.toString('base64').replace(/=+$/, '') !== bundle.signature.replace(/=+$/, '')) throw new Error('Definition signature encoding is invalid.');
  const valid = crypto.verify(null, Buffer.from(JSON.stringify(payload), 'utf8'), crypto.createPublicKey(key), signature);
  if (!valid) throw new Error('Definition signature verification failed.');
  const now = options.now ?? Date.now();
  if (payload.issuedAt > now + FUTURE_CLOCK_SKEW_MS) throw new Error('Definition bundle issue time is in the future.');
  if (payload.expiresAt <= now) throw new Error('Definition bundle has expired.');
  return payload;
}
async function atomicWrite(file, content) {
  const temp = file + '.tmp-' + process.pid + '-' + crypto.randomBytes(6).toString('hex');
  try {
    await fsp.writeFile(temp, content, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    await fsp.rename(temp, file);
  } catch (error) {
    await fsp.unlink(temp).catch(() => {});
    throw error;
  }
}
function clearLoaded(error) {
  malwareHashes = new Set(); allowHashes = new Set(); publisherThumbprints = new Set(); blockedDomains = new Set();
  state = { keyConfigured: !!publicKeyPem, loaded: false, error: error || 'No valid signed definition bundle is loaded.' };
}
function applyPayload(payload) {
  malwareHashes = new Set(payload.hashes);
  allowHashes = new Set(payload.allowlistHashes);
  publisherThumbprints = new Set(payload.trustedPublisherThumbprints);
  blockedDomains = new Set(payload.blockedDomains);
  metadata = { sequence: payload.sequence, keyId: payload.keyId, issuedAt: payload.issuedAt, expiresAt: payload.expiresAt };
  highestSequence = Math.max(highestSequence, payload.sequence);
  acceptedKeyId = payload.keyId;
  state = { keyConfigured: true, loaded: true, error: '', ...metadata, hashes: malwareHashes.size, allowlistHashes: allowHashes.size, trustedPublishers: publisherThumbprints.size, blockedDomains: blockedDomains.size };
}
function init(directory, options = {}) {
  dir = directory;
  fs.mkdirSync(dir, { recursive: true });
  const pinnedPath = options.publicKeyPath || path.join(__dirname, 'trusted-definition-key.pem');
  publicKeyPem = options.publicKeyPem || (() => { try { return fs.readFileSync(pinnedPath, 'utf8'); } catch { return ''; } })();
  try { if (publicKeyPem) crypto.createPublicKey(publicKeyPem); }
  catch { publicKeyPem = ''; }
  malwareHashes = new Set(); allowHashes = new Set(); publisherThumbprints = new Set(); blockedDomains = new Set();
  metadata = { sequence: 0, keyId: '', issuedAt: 0, expiresAt: 0 };
  highestSequence = 0; acceptedKeyId = ''; rollbackStateInvalid = false;
  if (!publicKeyPem) { clearLoaded('Trusted Ed25519 definition key is not configured. Unsigned or unverified definitions are ignored.'); return getStatus(); }

  const file = path.join(dir, 'signed-bundle.json');
  const stateFile = path.join(dir, 'signed-state.json');
  let watermarkExists = false;
  try {
    const watermark = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    if (!watermark || !Number.isSafeInteger(watermark.sequence) || watermark.sequence < 1 || !/^[a-f0-9]{16}$/i.test(watermark.keyId || '')) {
      throw new Error('Stored anti-rollback state is malformed. Refusing definition updates until it is repaired.');
    }
    watermarkExists = true;
    highestSequence = watermark.sequence;
    acceptedKeyId = watermark.keyId;
  } catch (error) {
    if (error.code !== 'ENOENT') {
      rollbackStateInvalid = true;
      clearLoaded(error.message || 'Stored anti-rollback state is invalid.');
      return getStatus();
    }
  }

  try {
    const raw = fs.readFileSync(file, 'utf8');
    const payload = verifyBundle(raw);
    if (acceptedKeyId && acceptedKeyId !== payload.keyId) throw new Error('Definition signing key changed without a supported key-rotation release.');
    if (highestSequence > payload.sequence) throw new Error('Definition rollback detected. The stored anti-rollback sequence is newer than this bundle.');
    applyPayload(payload);
    // Heal a missing/stale watermark after a valid bundle load. A local admin
    // can still roll back or delete app data; that limitation is disclosed.
    if (!watermarkExists || highestSequence < payload.sequence) {
      const watermark = JSON.stringify({ sequence: payload.sequence, keyId: payload.keyId, acceptedAt: Date.now() });
      fs.writeFileSync(stateFile, watermark, { flag: 'w', mode: 0o600 });
    }
  } catch (error) {
    clearLoaded(error.code === 'ENOENT' ? 'No signed definition bundle is installed yet.' : error.message);
  }
  return getStatus();
}

async function applySignedBundle(input, options = {}) {
  if (!dir) throw new Error('Definition storage is not initialized.');
  if (rollbackStateInvalid) throw new Error('Stored anti-rollback state is invalid. Refusing definition updates until it is repaired.');
  const payload = verifyBundle(input, options);
  const current = highestSequence || metadata.sequence || 0;
  if (payload.keyId !== acceptedKeyId && acceptedKeyId) throw new Error('Definition key rotation requires a separately reviewed application update.');
  if (payload.sequence <= current) throw new Error('Definition sequence is not newer than the highest previously accepted sequence.');
  const raw = typeof input === 'string' ? input : JSON.stringify(input);
  await atomicWrite(path.join(dir, 'signed-bundle.json'), raw);
  await atomicWrite(path.join(dir, 'signed-state.json'), JSON.stringify({ sequence: payload.sequence, keyId: payload.keyId, acceptedAt: Date.now() }));
  highestSequence = payload.sequence;
  acceptedKeyId = payload.keyId;
  applyPayload(payload);
  return getStatus();
}
async function readBoundedResponse(response, maxBytes = MAX_BUNDLE_BYTES) {
  const declared = Number(response.headers && response.headers.get('content-length') || 0);
  if (declared > maxBytes) throw new Error('Feed is larger than the allowed size.');
  if (!response.body || typeof response.body.getReader !== 'function') {
    const raw = Buffer.from(await response.arrayBuffer());
    if (raw.length > maxBytes) throw new Error('Feed is larger than the allowed size.');
    return raw;
  }
  const reader = response.body.getReader();
  const chunks = []; let total = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > maxBytes) { await reader.cancel().catch(() => {}); throw new Error('Feed is larger than the allowed size.'); }
      chunks.push(Buffer.from(part.value));
    }
  } finally { reader.releaseLock?.(); }
  return Buffer.concat(chunks, total);
}
async function fetchText(url, maxBytes = MAX_BUNDLE_BYTES) {
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error('Feed URL is invalid.'); }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) throw new Error('Feed URL must use HTTPS without embedded credentials.');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  try {
    const response = await fetch(parsed.href, { signal: controller.signal, redirect: 'error', cache: 'no-store' });
    if (!response.ok) throw new Error('Feed returned HTTP ' + response.status);
    return (await readBoundedResponse(response, maxBytes)).toString('utf8');
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('Feed request timed out.');
    throw error;
  } finally { clearTimeout(timer); }
}
async function updateSignedBundle(url, fetcher = fetchText) {
  const text = await fetcher(url);
  return applySignedBundle(text);
}
function getStatus() {
  return { ...state, highestSequence, rollbackStateInvalid, hashes: malwareHashes.size, allowlistHashes: allowHashes.size, trustedPublishers: publisherThumbprints.size, blockedDomains: blockedDomains.size };
}
module.exports = {
  FORMAT, MAX_BUNDLE_BYTES, MAX_HASHES, canonicalPayload, keyIdFor, verifyBundle, init, applySignedBundle,
  updateSignedBundle, fetchText, readBoundedResponse,
  has: hash => malwareHashes.has(String(hash).toLowerCase()),
  isAllowlistedHash: hash => allowHashes.has(String(hash).toLowerCase()),
  isTrustedPublisher: thumb => publisherThumbprints.has(String(thumb).replace(/\s+/g, '').toUpperCase()),
  blockedDomains: () => [...blockedDomains],
  count: () => malwareHashes.size,
  getStatus,
  // Test-only helper. The application exposes no IPC method for directly injecting hashes.
  add: hash => { if (HASH_RE.test(String(hash))) malwareHashes.add(String(hash).toLowerCase()); }
};
