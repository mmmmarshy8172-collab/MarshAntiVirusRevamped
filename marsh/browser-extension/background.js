'use strict';
importScripts('rules.js', 'script-policy.js');
const scriptFetchPerTabLimiter = MarshScriptPolicy.createRateLimiter(20, 60 * 1000);
const scriptFetchGlobalLimiter = MarshScriptPolicy.createRateLimiter(120, 60 * 1000);
const MAX_CONCURRENT_SCRIPT_FETCHES = 8;
let activeScriptFetches = 0;


const ALARM = 'marsh-signed-definitions-refresh';
const REFRESH_INTERVAL_MINUTES = 30;
const DEFAULT_SIGNED_FEED_URL = 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/';
const MAX_BUNDLE_BYTES = 30 * 1024 * 1024;
const MAX_VALIDITY_MS = 366 * 24 * 60 * 60 * 1000;

function b64ToBytes(value) {
  const raw = atob(value);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}
function pemToBytes(pem) {
  const body = String(pem).replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, '');
  return b64ToBytes(body);
}
function canonical(bundle) {
  const hashes = MarshRules.normalizeHashes(bundle.hashes || []);
  const allowlistHashes = MarshRules.normalizeHashes(bundle.allowlistHashes || []);
  const trustedPublisherThumbprints = MarshRules.normalizeThumbprints(bundle.trustedPublisherThumbprints || []);
  const blockedDomains = MarshRules.normalizeDomains(bundle.blockedDomains || []);
  return {
    format: 'marsh-definition-bundle-v1',
    keyId: String(bundle.keyId || ''),
    sequence: Number(bundle.sequence),
    issuedAt: Number(bundle.issuedAt),
    expiresAt: Number(bundle.expiresAt),
    hashes,
    allowlistHashes,
    trustedPublisherThumbprints,
    blockedDomains
  };
}
async function verifySignedBundle(text) {
  if (new TextEncoder().encode(text).length > MAX_BUNDLE_BYTES) throw new Error('Signed bundle is too large.');
  let bundle;
  try { bundle = JSON.parse(text); } catch { throw new Error('Definition bundle is not valid JSON.'); }
  if (!bundle || bundle.format !== 'marsh-definition-bundle-v1' || typeof bundle.signature !== 'string') throw new Error('Definition bundle signature is missing.');
  const keyResponse = await fetch(chrome.runtime.getURL('trusted-definition-key.pem'));
  if (!keyResponse.ok) throw new Error('The extension does not contain a pinned definition public key.');
  const spki = pemToBytes(await keyResponse.text());
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', spki));
  const keyId = [...digest.slice(0, 8)].map(value => value.toString(16).padStart(2, '0')).join('');
  const payload = canonical(bundle);
  if (payload.keyId !== keyId) throw new Error('Bundle signing key does not match the extension trust key.');
  if (!Number.isSafeInteger(payload.sequence) || payload.sequence < 1 || !Number.isSafeInteger(payload.issuedAt) || !Number.isSafeInteger(payload.expiresAt)) throw new Error('Bundle metadata is invalid.');
  if (payload.issuedAt > Date.now() + 300000 || payload.expiresAt <= Date.now() || payload.expiresAt - payload.issuedAt > MAX_VALIDITY_MS) throw new Error('Bundle is expired or has an invalid validity period.');
  const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  const signature = b64ToBytes(bundle.signature);
  if (signature.length !== 64) throw new Error('Bundle signature has an invalid length.');
  const valid = await crypto.subtle.verify('Ed25519', key, signature, new TextEncoder().encode(JSON.stringify(payload)));
  if (!valid) throw new Error('Ed25519 signature verification failed.');
  const bundleDigest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))].map(x => x.toString(16).padStart(2, '0')).join('');
  return { payload, bundleDigest };
}

async function refreshFeed() {
  const stored = await chrome.storage.local.get(['bundleUrl', 'highestSequence', 'highestBundleDigest']);
  const url = String(stored.bundleUrl || DEFAULT_SIGNED_FEED_URL).trim();
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error('Signed bundle URL is invalid.'); }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) throw new Error('Signed bundle URL must use HTTPS.');
  const permitted = await chrome.permissions.contains({ origins: [parsed.origin + '/*'] });
  if (!permitted) throw new Error('Grant the extension permission to access the signed bundle host.');
  const siteAccess = await chrome.permissions.contains({ origins: ['http://*/*', 'https://*/*'] });
  if (!siteAccess) throw new Error('Website access is restricted. Allow Marsh Web Protection on all HTTP and HTTPS sites so its warning page can appear.');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  try {
    const response = await fetch(parsed.href, { cache: 'no-store', redirect: 'error', signal: controller.signal });
    if (!response.ok) throw new Error(`Signed definitions returned HTTP ${response.status}`);
    const declared = Number(response.headers.get('content-length') || 0);
    if (declared > MAX_BUNDLE_BYTES) throw new Error('Signed bundle is larger than the allowed size.');
    if (!response.body || !response.body.getReader) throw new Error('Streaming response support is required.');
    const reader = response.body.getReader();
    const chunks = []; let total = 0;
    try {
      for (;;) {
        const part = await reader.read();
        if (part.done) break;
        total += part.value.byteLength;
        if (total > MAX_BUNDLE_BYTES) { await reader.cancel(); throw new Error('Signed bundle is larger than the allowed size.'); }
        chunks.push(part.value);
      }
    } finally { reader.releaseLock(); }
    const all = new Uint8Array(total); let offset = 0;
    for (const chunk of chunks) { all.set(chunk, offset); offset += chunk.byteLength; }
    const text = new TextDecoder('utf-8', { fatal: true }).decode(all);
    const { payload, bundleDigest } = await verifySignedBundle(text);
    const previousSequence = Number(stored.highestSequence || 0);
    if (payload.sequence < previousSequence || (payload.sequence === previousSequence && stored.highestBundleDigest && stored.highestBundleDigest !== bundleDigest)) {
      throw new Error('A definition rollback or same-sequence replacement was rejected.');
    }
    if (payload.blockedDomains.length > MarshRules.MAX_RULES) throw new Error(`Signed bundle has ${payload.blockedDomains.length} domains; this extension build supports at most ${MarshRules.MAX_RULES}.`);
    const rules = MarshRules.makeRules(payload.blockedDomains);
    const current = await chrome.declarativeNetRequest.getDynamicRules();
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: current.map(rule => rule.id), addRules: rules });
    const status = { ok: true, siteAccess: true, rules: rules.length, navigationRules: rules.filter(rule => Array.isArray(rule.condition.resourceTypes) && rule.condition.resourceTypes.includes('main_frame')).length, sequence: payload.sequence, expiresAt: payload.expiresAt, updatedAt: Date.now(), error: '' };
    await chrome.storage.local.set({ marshStatus: status, highestSequence: payload.sequence, highestBundleDigest: bundleDigest });
    return status;
  } catch (error) {
    const currentRules = await chrome.declarativeNetRequest.getDynamicRules();
    const siteAccess = await chrome.permissions.contains({ origins: ['http://*/*', 'https://*/*'] }).catch(() => false);
    const status = { ok: false, siteAccess, rules: currentRules.length, navigationRules: currentRules.filter(rule => Array.isArray(rule.condition.resourceTypes) && rule.condition.resourceTypes.includes('main_frame')).length, updatedAt: Date.now(), error: String(error.message || error).slice(0, 500) };
    await chrome.storage.local.set({ marshStatus: status });
    return status;
  } finally { clearTimeout(timer); }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(ALARM, { periodInMinutes: REFRESH_INTERVAL_MINUTES });
  refreshFeed().catch(() => {});
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(ALARM, { periodInMinutes: REFRESH_INTERVAL_MINUTES });
  refreshFeed().catch(() => {});
});
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === ALARM) refreshFeed().catch(() => {}); });

/*
 * Capture the top-level URL before declarativeNetRequest redirects it.
 * The browser warning page can then request the hostname from this worker;
 * document.referrer is not reliable for extension redirects.
 */
chrome.webNavigation.onBeforeNavigate.addListener(details => {
  if (details.frameId !== 0 || !Number.isInteger(details.tabId) || details.tabId < 0) return;
  let parsed;
  try { parsed = new URL(details.url); } catch { return; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || hostname.length > 253) return;
  chrome.storage.session.set({
    ['marshBlockedHost:' + details.tabId]: { hostname, capturedAt: Date.now() }
  }).catch(() => {});
}, { url: [{ schemes: ['http', 'https'] }] });

/*
 * Single-page applications can change their visible route without a document
 * reload. Ask the top-frame content script to re-inspect after History API
 * navigation so page, links, forms and script evidence use the current URL.
 */
chrome.webNavigation.onHistoryStateUpdated.addListener(details => {
  if (details.frameId !== 0 || !Number.isInteger(details.tabId) || details.tabId < 0) return;
  let parsed;
  try { parsed = new URL(details.url); } catch { return; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
  chrome.tabs.sendMessage(details.tabId, { type: 'marsh-page-navigation' }, { frameId: 0 }).catch(() => {});
}, { url: [{ schemes: ['http', 'https'] }] });

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.type === 'inspect-external-script' && typeof message.url === 'string') {
    const senderUrl = String(_sender && _sender.url || '');
    let target, source;
    try { target = new URL(message.url); source = new URL(senderUrl); } catch { sendResponse({ ok: false, error: 'Invalid script URL.' }); return false; }
    const tabId = Number(_sender && _sender.tab && _sender.tab.id);
    if (_sender.id !== chrome.runtime.id || !Number.isInteger(tabId) || tabId < 0 ||
        !MarshScriptPolicy.allowedExternalScriptFetch(target.href, source.href, _sender.frameId)) {
      sendResponse({ ok: false, error: 'Script URL is outside inspection policy.' }); return false;
    }
    if (activeScriptFetches >= MAX_CONCURRENT_SCRIPT_FETCHES ||
        !scriptFetchPerTabLimiter.allow(tabId) ||
        !scriptFetchGlobalLimiter.allow('global')) {
      sendResponse({ ok: false, error: 'External script inspection rate limit reached.' }); return false;
    }
    activeScriptFetches++;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    fetch(target.href, { method: 'GET', credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer', signal: controller.signal })
      .then(async response => {
        if (!response.ok) throw new Error('HTTP ' + response.status);
        const type = String(response.headers.get('content-type') || '').toLowerCase();
        if (type && !['javascript', 'ecmascript', 'text/plain', 'application/octet-stream'].some(part => type.includes(part))) throw new Error('Not a script content type.');
        const declared = Number(response.headers.get('content-length') || 0);
        if (declared > 131072) throw new Error('Script exceeds inspection size limit.');
        if (!response.body || !response.body.getReader) throw new Error('Streaming response is unavailable.');
        const reader = response.body.getReader(), chunks = [];
        let total = 0;
        try {
          while (total < 131072) {
            const part = await reader.read();
            if (part.done) break;
            const take = part.value.subarray(0, Math.max(0, 131072 - total));
            chunks.push(take); total += take.byteLength;
            if (take.byteLength < part.value.byteLength || total >= 131072) { await reader.cancel(); break; }
          }
        } finally { reader.releaseLock(); }
        const all = new Uint8Array(total); let offset = 0;
        for (const chunk of chunks) { all.set(chunk, offset); offset += chunk.byteLength; }
        const text = new TextDecoder('utf-8').decode(all);
        sendResponse({ ok: true, text });
      })
      .catch(error => sendResponse({ ok: false, error: String(error.message || error).slice(0, 160) }))
      .finally(() => { clearTimeout(timer); activeScriptFetches = Math.max(0, activeScriptFetches - 1); });
    return true;
  }
  if (message && message.type === 'block-suspicious-page') {
    const tabId = _sender && _sender.tab && _sender.tab.id;
    const senderUrl = String(_sender && _sender.url || '');
    let parsed;
    try { parsed = new URL(senderUrl); } catch { sendResponse({ ok: false, error: 'Invalid page origin.' }); return false; }
    const score = Number(message.score), independentSignals = Number(message.independentSignals);
    const findings = Array.isArray(message.findings) ? message.findings.filter(x => typeof x === 'string').slice(0, 8).map(x => x.slice(0, 240)) : [];
    if (_sender.id !== chrome.runtime.id || !Number.isInteger(tabId) || tabId < 0 ||
        !['http:', 'https:'].includes(parsed.protocol) || !Number.isFinite(score) ||
        score < 85 || independentSignals < 2 || findings.length < 2) {
      sendResponse({ ok: false, error: 'Local block threshold was not met.' }); return false;
    }
    const hostname = parsed.hostname.toLowerCase();
    const key = 'marshBlockedHost:' + tabId;
    chrome.storage.session.set({ [key]: {
      hostname, source: 'local-code-review', score: Math.min(100, Math.round(score)),
      findings, capturedAt: Date.now()
    }}).then(() => chrome.tabs.update(tabId, { url: chrome.runtime.getURL('blocked.html') }))
      .then(() => sendResponse({ ok: true, hostname }))
      .catch(error => sendResponse({ ok: false, error: String(error && error.message || error).slice(0, 200) }));
    return true;
  }
  if (message && message.type === 'get-blocked-host') {
    const tabId = Number(message.tabId);
    const extensionPage = String(_sender && _sender.url || '').startsWith('chrome-extension://' + chrome.runtime.id + '/blocked.html');
    if (!extensionPage || !Number.isInteger(tabId) || tabId < 0) { sendResponse({ hostname: '' }); return false; }
    const key = 'marshBlockedHost:' + tabId;
    chrome.storage.session.get(key).then(async data => {
      const entry = data[key];
      await chrome.storage.session.remove(key);
      const fresh = entry && Date.now() - Number(entry.capturedAt) <= 30000;
      sendResponse({
        hostname: fresh ? String(entry.hostname || '') : '',
        source: fresh ? String(entry.source || 'signed-domain-list') : '',
        score: fresh ? Number(entry.score || 0) : 0,
        findings: fresh && Array.isArray(entry.findings) ? entry.findings.slice(0, 8) : []
      });
    }).catch(() => sendResponse({ hostname: '' }));
    return true;
  }

  if (message && message.type === 'set-url' && typeof message.url === 'string') {
    let parsed;
    try { parsed = new URL(message.url); if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.href.length > 2048) throw new Error('Use an HTTPS URL without embedded credentials.'); }
    catch (error) { sendResponse({ ok: false, error: error.message }); return false; }
    chrome.permissions.contains({ origins: [parsed.origin + '/*'] }).then(async permitted => {
      if (!permitted) throw new Error('Grant access to this host from the extension popup first.');
      await chrome.storage.local.set({ bundleUrl: parsed.href });
      const status = await refreshFeed();
      sendResponse({ ok: true, status });
    }).catch(error => sendResponse({ ok: false, error: String(error.message || error) }));
    return true;
  }
  if (message && message.type === 'refresh') { refreshFeed().then(sendResponse).catch(error => sendResponse({ ok: false, error: String(error.message || error) })); return true; }
  if (message && message.type === 'status') {
    Promise.all([chrome.storage.local.get(['marshStatus', 'bundleUrl']), chrome.declarativeNetRequest.getDynamicRules(), chrome.permissions.contains({ origins: ['http://*/*', 'https://*/*'] })])
      .then(([data, rules, siteAccess]) => sendResponse({ ...(data.marshStatus || { ok: false, updatedAt: null, error: 'Grant host permission and run the first signed update.' }), siteAccess, rules: rules.length, navigationRules: rules.filter(rule => Array.isArray(rule.condition.resourceTypes) && rule.condition.resourceTypes.includes('main_frame')).length, bundleUrl: data.bundleUrl || DEFAULT_SIGNED_FEED_URL }))
      .catch(error => sendResponse({ ok: false, error: String(error.message || error) }));
    return true;
  }
  return false;
});
