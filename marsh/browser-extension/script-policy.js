'use strict';
(function installMarshScriptPolicy(root) {
  const BLOCKED_SUFFIXES = new Set(['localhost', 'local', 'internal', 'lan', 'home', 'test', 'invalid', 'example', 'onion']);
  function allowedExternalScriptFetch(rawUrl, pageUrl, frameId = 0) {
    if (!Number.isInteger(frameId) || frameId !== 0) return false;
    let target, page;
    try { target = new URL(rawUrl); page = new URL(pageUrl); } catch { return false; }
    if (!['http:', 'https:'].includes(target.protocol) || !['http:', 'https:'].includes(page.protocol)) return false;
    if (target.username || target.password || target.href.length > 2048) return false;
    const host = target.hostname.toLowerCase().replace(/\.$/, '');
    if (!host || host.length > 253 || !host.includes('.') || host.includes(':') || host.startsWith('[')) return false;
    if (/^\d+(?:\.\d+){3}$/.test(host) || /^\d+$/.test(host)) return false;
    const labels = host.split('.');
    if (labels.some(label => !label || label.length > 63) || BLOCKED_SUFFIXES.has(labels[labels.length - 1])) return false;
    if (target.port && !['80', '443'].includes(target.port)) return false;
    return true;
  }
  const api = Object.freeze({ allowedExternalScriptFetch });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MarshScriptPolicy = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
