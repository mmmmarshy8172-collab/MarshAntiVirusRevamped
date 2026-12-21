'use strict';
// Adapters for Electron safeStorage across the async API's object return and
// the legacy synchronous API. Encrypted values remain base64 on disk.

function decodeBase64(value, label = 'Encrypted value') {
  if (typeof value !== 'string' || !value || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error(`${label} is not valid base64 data.`);
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value) throw new Error(`${label} is not canonical base64 data.`);
  return bytes;
}

function requireSafeStorage(api) {
  if (!api || (typeof api.encryptStringAsync !== 'function' && typeof api.encryptString !== 'function') ||
      (typeof api.decryptStringAsync !== 'function' && typeof api.decryptString !== 'function')) {
    throw new Error('Electron safeStorage APIs are unavailable.');
  }
  return api;
}

function create(api) {
  const safeStorage = requireSafeStorage(api);

  async function available() {
    try {
      if (typeof safeStorage.isAsyncEncryptionAvailable === 'function') {
        return !!(await safeStorage.isAsyncEncryptionAvailable());
      }
      return typeof safeStorage.isEncryptionAvailable === 'function' && safeStorage.isEncryptionAvailable();
    } catch {
      return false;
    }
  }

  async function encryptText(text) {
    if (typeof text !== 'string') throw new Error('Only string data can be protected by safeStorage.');
    const encrypted = typeof safeStorage.encryptStringAsync === 'function'
      ? await safeStorage.encryptStringAsync(text)
      : safeStorage.encryptString(text);
    if (!Buffer.isBuffer(encrypted) && !(encrypted instanceof Uint8Array)) {
      throw new Error('Electron safeStorage returned an invalid encrypted value.');
    }
    return Buffer.from(encrypted).toString('base64');
  }

  async function decryptText(encoded) {
    const ciphertext = decodeBase64(encoded);
    if (ciphertext.length === 0) throw new Error('Encrypted value is empty.');

    if (typeof safeStorage.decryptStringAsync === 'function') {
      const response = await safeStorage.decryptStringAsync(ciphertext);
      // Electron 45+ returns { result: string, shouldReEncrypt: boolean }.
      // Older wrappers/tests may return a string, and the legacy sync API does.
      if (typeof response === 'string') return { value: response, reEncryptedValue: null };
      if (!response || typeof response !== 'object' || typeof response.result !== 'string') {
        throw new Error('Electron safeStorage returned an invalid decryption result.');
      }
      const reEncryptedValue = response.shouldReEncrypt === true
        ? await encryptText(response.result)
        : null;
      return { value: response.result, reEncryptedValue };
    }

    const result = safeStorage.decryptString(ciphertext);
    if (typeof result !== 'string') throw new Error('Electron safeStorage returned an invalid decryption result.');
    return { value: result, reEncryptedValue: null };
  }

  async function credentialEncrypt(value) {
    return encryptText(value);
  }

  async function credentialDecrypt(encoded) {
    const opened = await decryptText(encoded);
    return opened.reEncryptedValue
      ? { value: opened.value, reEncryptedValue: opened.reEncryptedValue }
      : opened.value;
  }

  async function quarantineEncrypt(raw) {
    if (!Buffer.isBuffer(raw) || raw.length !== 32) throw new Error('Quarantine key must be exactly 32 bytes.');
    return encryptText(raw.toString('base64'));
  }

  async function quarantineDecrypt(encoded) {
    const opened = await decryptText(encoded);
    const key = decodeBase64(opened.value, 'Decrypted quarantine key');
    if (key.length !== 32) throw new Error('Decrypted quarantine key must be exactly 32 bytes.');
    return opened.reEncryptedValue
      ? { key, reEncryptedValue: opened.reEncryptedValue }
      : key;
  }

  return Object.freeze({
    available,
    credential: Object.freeze({ available, encrypt: credentialEncrypt, decrypt: credentialDecrypt }),
    quarantine: Object.freeze({ available, encrypt: quarantineEncrypt, decrypt: quarantineDecrypt })
  });
}

module.exports = { create, decodeBase64 };
