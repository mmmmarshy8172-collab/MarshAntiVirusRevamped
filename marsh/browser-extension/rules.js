'use strict';
(function installMarshRules(root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MarshRules = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function createMarshRules() {
  const HASH = /^[a-f0-9]{64}$/i;
  const THUMB = /^[a-f0-9]{40,128}$/i;
  // Explicitly include main_frame so signed domains are blocked on direct
  // navigation as well as embedded and other network requests.
  // Redirects require host access to the requested website; the manifest
  // requests that access so Marsh can show its branded warning/AI page.
  const BLOCKED_RESOURCE_TYPES = Object.freeze([
    'main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font',
    'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'other'
  ]);
  function validDomain(value) {
    const domain = String(value || '').trim().toLowerCase().replace(/\.$/, '');
    if (!domain || domain.length > 253 || domain === 'localhost' || domain.endsWith('.local') || domain.endsWith('.internal')) return false;
    const labels = domain.split('.');
    return labels.length >= 2 && labels.every(label => label.length > 0 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) && /^[a-z]{2,63}$/.test(labels[labels.length - 1]);
  }
  function normalizeDomains(values) {
    if (!Array.isArray(values) || values.length > 50000) throw new Error('Invalid signed domain list.');
    const output = [...new Set(values.map(value => {
      if (!validDomain(value)) throw new Error('Signed domain list contains an invalid domain.');
      return String(value).trim().toLowerCase().replace(/\.$/, '');
    }))].sort();
    return output;
  }
  function normalizeHashes(values) {
    if (!Array.isArray(values) || values.length > 500000) throw new Error('Invalid signed hash list.');
    return [...new Set(values.map(value => {
      if (typeof value !== 'string' || !HASH.test(value.trim())) throw new Error('Signed hash list contains an invalid SHA-256.');
      return value.trim().toLowerCase();
    }))].sort();
  }
  function normalizeThumbprints(values) {
    if (!Array.isArray(values) || values.length > 5000) throw new Error('Invalid signed publisher list.');
    return [...new Set(values.map(value => {
      if (typeof value !== 'string') throw new Error('Signed publisher list contains an invalid certificate thumbprint.');
      const normalized = value.trim().replace(/\s+/g, '').toUpperCase();
      if (!THUMB.test(normalized)) throw new Error('Signed publisher list contains an invalid certificate thumbprint.');
      return normalized;
    }))].sort();
  }
  function makeRules(domains) {
    const normalized = normalizeDomains(domains);
    if (normalized.length > 5000) throw new Error('Signed domain bundle exceeds this extension build’s 5,000-rule safety limit.');
    return normalized.map((domain, index) => ({
      id: index + 1,
      priority: 1,
      // Redirect top-level visits to the packaged Marsh warning page.
      // The manifest requests HTTP/HTTPS host access so this redirect is
      // authorized for every website covered by the signed definitions.
      action: { type: 'redirect', redirect: { extensionPath: '/blocked.html' } },
      condition: { requestDomains: [domain], resourceTypes: [...BLOCKED_RESOURCE_TYPES] }
    }));
  }
  return Object.freeze({ validDomain, normalizeDomains, normalizeHashes, normalizeThumbprints, makeRules, MAX_RULES: 5000 });
});
