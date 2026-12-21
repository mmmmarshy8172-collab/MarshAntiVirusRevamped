'use strict';
// Encrypted quarantine. On Windows the data-encryption key is protected with Electron safeStorage (DPAPI).
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');
let dir = null;
let key = null;
let keyProtector = null;

async function init(directory, protector = null) {
  dir = directory;
  key = null;
  keyProtector = protector;
  fs.mkdirSync(dir, { recursive: true });
  const protectedPath = path.join(dir, '.key.osprotected');
  const legacyPath = path.join(dir, '.key');
  const canProtect = keyProtector && await keyProtector.available();
  if (canProtect) {
    if (fs.existsSync(protectedPath)) {
      // Do not silently generate a new key if the existing protected key cannot be opened.
      const priorProtectedValue = fs.readFileSync(protectedPath, 'utf8');
      const opened = await keyProtector.decrypt(priorProtectedValue);
      if (Buffer.isBuffer(opened)) {
        key = opened;
      } else if (opened && Buffer.isBuffer(opened.key)) {
        key = opened.key;
        if (typeof opened.reEncryptedValue === 'string' && opened.reEncryptedValue) {
          // Replace the DPAPI ciphertext atomically after validating the decrypted key.
          // If persistence fails, keep using the verified key and retain the old file.
          const rotatedPath = protectedPath + '.rotate-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
          try {
            fs.writeFileSync(rotatedPath, opened.reEncryptedValue, { flag: 'wx', mode: 0o600 });
            if (fs.readFileSync(protectedPath, 'utf8') === priorProtectedValue) fs.renameSync(rotatedPath, protectedPath);
            else fs.unlinkSync(rotatedPath);
          } catch {
            try { fs.unlinkSync(rotatedPath); } catch {}
          }
        }
      } else {
        throw new Error('Quarantine key protector returned an invalid result.');
      }
    } else if (fs.existsSync(legacyPath)) {
      key = fs.readFileSync(legacyPath);
      fs.writeFileSync(protectedPath, await keyProtector.encrypt(key), { mode: 0o600, flag: 'wx' });
      fs.unlinkSync(legacyPath);
    } else {
      key = crypto.randomBytes(32);
      fs.writeFileSync(protectedPath, await keyProtector.encrypt(key), { mode: 0o600, flag: 'wx' });
    }
  } else {
    // If this installation already has a DPAPI-protected key, never create a replacement
    // plaintext key when OS-backed decryption is temporarily unavailable. Doing so would
    // make the existing quarantine unreadable. Fail closed and leave all data untouched.
    if (fs.existsSync(protectedPath)) {
      throw new Error('Windows secure key storage is unavailable. Existing quarantine data was left untouched; restart the app and try again.');
    }
    // Retained for engine-only tests and non-Windows development without safeStorage.
    try { key = fs.readFileSync(legacyPath); }
    catch { key = crypto.randomBytes(32); fs.writeFileSync(legacyPath, key, { mode: 0o600, flag: 'wx' }); }
  }
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('Quarantine encryption key is invalid; existing quarantine data was not changed.');
}

const metaPath = id => path.join(dir, id + '.json');
const dataPath = id => path.join(dir, id + '.quar');
const validId = id => typeof id === 'string' && /^[a-f0-9-]{36}$/i.test(id);
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs;
function metadataAad(meta) {
  return Buffer.from(JSON.stringify({
    v: 2, id: meta.id, name: meta.name, origin: meta.origin, threat: meta.threat,
    score: meta.score, size: meta.size, date: meta.date
  }), 'utf8');
}

async function add(file, threat, score = 100, expectedSha256 = null) {
  const before = await fsp.lstat(file);
  if (!before.isFile() || before.isSymbolicLink()) throw new Error('Only regular files can be quarantined.');
  const id = crypto.randomUUID();
  const iv = crypto.randomBytes(12);
  const meta = {
    v: 2, id, name: path.basename(file), origin: path.resolve(file),
    threat: String(threat || 'Flagged file').slice(0, 1000),
    score: Math.max(0, Math.min(100, Number(score) || 0)),
    size: before.size, date: Date.now()
  };
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  // Bind restore-critical metadata to the ciphertext. Changing the original
  // path, item ID or other authenticated fields makes decryption fail.
  cipher.setAAD(metadataAad(meta));
  const hasher = crypto.createHash('sha256');
  const source = fs.createReadStream(file);
  source.on('data', chunk => hasher.update(chunk));
  try {
    await pipeline(source, cipher, fs.createWriteStream(dataPath(id), { flags: 'wx', mode: 0o600 }));
    const copiedHash = hasher.digest('hex');
    if (expectedSha256 && copiedHash.toLowerCase() !== String(expectedSha256).toLowerCase()) {
      throw new Error('The file changed after it was scanned. It was not removed; scan it again.');
    }
    const afterCopy = await fsp.lstat(file);
    if (!sameFile(before, afterCopy)) throw new Error('The file changed during quarantine. It was not removed; scan it again.');
    meta.sha256 = copiedHash;
    meta.iv = iv.toString('hex');
    meta.tag = cipher.getAuthTag().toString('hex');
    await fsp.writeFile(metaPath(id), JSON.stringify(meta), { flag: 'wx', mode: 0o600 });
    const beforeDelete = await fsp.lstat(file);
    if (!sameFile(before, beforeDelete)) throw new Error('The original file changed before removal. It was left in place.');
    await fsp.unlink(file);
    return meta;
  } catch (error) {
    await fsp.unlink(dataPath(id)).catch(() => {});
    await fsp.unlink(metaPath(id)).catch(() => {});
    throw error;
  }
}

async function list() {
  const out = [];
  const names = await fsp.readdir(dir).catch(() => []);
  for (const name of names) {
    if (!name.endsWith('.json')) continue;
    try {
      const meta = JSON.parse(await fsp.readFile(path.join(dir, name), 'utf8'));
      if (!validId(meta.id) || name !== meta.id + '.json' || typeof meta.origin !== 'string' || !path.isAbsolute(meta.origin)) continue;
      out.push(meta);
    } catch {}
  }
  return out.sort((a, b) => b.date - a.date);
}

async function restore(id) {
  if (!validId(id)) throw new Error('Invalid quarantine item.');
  const meta = JSON.parse(await fsp.readFile(metaPath(id), 'utf8'));
  if (meta.id !== id || typeof meta.origin !== 'string' || !path.isAbsolute(meta.origin) ||
      ![undefined, 1, 2].includes(meta.v)) throw new Error('Quarantine metadata is invalid.');
  if (!/^[a-f0-9]{24}$/i.test(meta.iv || '') || !/^[a-f0-9]{32}$/i.test(meta.tag || '')) throw new Error('Quarantine encryption metadata is invalid.');
  if (meta.v === 2 && (typeof meta.name !== 'string' || typeof meta.threat !== 'string' ||
      !Number.isFinite(meta.score) || !Number.isSafeInteger(meta.size) || !Number.isSafeInteger(meta.date))) {
    throw new Error('Authenticated quarantine metadata is incomplete.');
  }
  let destination = path.resolve(meta.origin);
  if (fs.existsSync(destination)) {
    const parsed = path.parse(destination);
    destination = path.join(parsed.dir, parsed.name + ' (restored)' + parsed.ext);
  }
  await fsp.mkdir(path.dirname(destination), { recursive: true });
  const temp = destination + '.marsh-restore-' + crypto.randomBytes(6).toString('hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(meta.iv, 'hex'));
  if (meta.v === 2) decipher.setAAD(metadataAad(meta)); // legacy v1 entries did not authenticate metadata
  decipher.setAuthTag(Buffer.from(meta.tag, 'hex'));
  try {
    await pipeline(fs.createReadStream(dataPath(id)), decipher, fs.createWriteStream(temp, { flags: 'wx', mode: 0o600 }));
    if (meta.sha256) {
      const hash = crypto.createHash('sha256');
      for await (const chunk of fs.createReadStream(temp)) hash.update(chunk);
      if (hash.digest('hex') !== meta.sha256) throw new Error('Restored file integrity check failed.');
    }
    await fsp.rename(temp, destination);
    await remove(id);
    return destination;
  } catch (error) {
    await fsp.unlink(temp).catch(() => {});
    if (error.message === 'Restored file integrity check failed.') throw error;
    throw new Error('Quarantined file could not be authenticated or restored.');
  }
}

async function remove(id) {
  if (!validId(id)) throw new Error('Invalid quarantine item.');
  await fsp.unlink(dataPath(id)).catch(() => {});
  await fsp.unlink(metaPath(id)).catch(() => {});
}

module.exports = { init, add, list, restore, remove, dir: () => dir };
