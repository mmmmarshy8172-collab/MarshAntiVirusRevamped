
'use strict';
// Holds API credentials in memory and persists only OS-protected ciphertext.
// The protector is injected so this module can be tested without Electron.
const KEYS = new Set(['vtKey', 'mbKey']);

function create(settings, protector) {
  if (!settings || typeof settings !== 'object') {
    throw new Error('Settings object is required.');
  }
  if (!protector ||
      typeof protector.available !== 'function' ||
      typeof protector.encrypt !== 'function' ||
      typeof protector.decrypt !== 'function') {
    throw new Error('An operating-system credential protector is required.');
  }

  const memory = { vtKey: '', mbKey: '' };
  let available = false;

  async function init() {
    available = await protector.available();
    const warnings = [];

    for (const key of KEYS) {
      const protectedName = key + 'Protected';
      const protectedValue = settings[protectedName];

      if (typeof protectedValue === 'string' && protectedValue) {
        if (!available) {
          warnings.push(
            `${key} could not be unlocked because Windows secure storage is unavailable.`
          );
          continue;
        }

        try {
          const opened = await protector.decrypt(protectedValue);

          if (typeof opened === 'string') {
            memory[key] = opened;
          } else if (opened && typeof opened.value === 'string') {
            memory[key] = opened.value;

            if (typeof opened.reEncryptedValue === 'string' &&
                opened.reEncryptedValue) {
              settings[protectedName] = opened.reEncryptedValue;
            }
          } else {
            throw new Error('Credential protector returned an invalid result.');
          }
        } catch {
          warnings.push(
            `${key} could not be decrypted; the saved encrypted value was preserved.`
          );
        }
      } else if (typeof settings[key] === 'string' && settings[key]) {
        // Migrate older versions that persisted plaintext keys in state.json.
        memory[key] = settings[key];

        if (available) {
          settings[protectedName] = await protector.encrypt(memory[key]);
          delete settings[key];
        } else {
          warnings.push(
            `${key} is still stored by an older version and could not be migrated yet.`
          );
        }
      }
    }

    return warnings;
  }

  async function set(key, value) {
    if (!KEYS.has(key)) {
      throw new Error('Unknown credential setting.');
    }

    const text = String(value || '').trim().slice(0, 500);

    if (!text) {
      delete settings[key + 'Protected'];
      delete settings[key];
      memory[key] = '';
      return;
    }

    if (!available) {
      available = await protector.available();
    }

    if (!available) {
      throw new Error(
        'Windows secure credential storage is unavailable. The API key was not saved.'
      );
    }

    const encrypted = await protector.encrypt(text);
    settings[key + 'Protected'] = encrypted;
    delete settings[key];
    memory[key] = text;
  }

  return Object.freeze({
    init,
    set,
    get: key => KEYS.has(key) ? memory[key] : ''
  });
}

module.exports = { create };
