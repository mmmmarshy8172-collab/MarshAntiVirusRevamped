'use strict';
(function installMarshScriptPolicy(root) {
  const BLOCKED_SUFFIXES = new Set([
    'localhost', 'local', 'internal', 'lan', 'home', 'test', 'invalid',
    'example', 'onion', 'corp', 'arpa'
  ]);
  const TWO_LABEL_PUBLIC_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au',
    'edu.au', 'co.nz', 'org.nz', 'com.br', 'com.cn', 'com.sg', 'com.jp',
    'co.jp', 'co.in', 'firm.in', 'net.in', 'org.in', 'co.za', 'com.mx',
    'com.tr', 'com.tw', 'com.hk', 'com.ar', 'com.my', 'com.ph', 'com.ng'
  ]);
  // Shared-hosting suffixes assign unrelated customers separate subdomains.
  // Do not treat every customer on one platform as the same first-party site.
  const TENANT_SUFFIXES = new Set([
    'github.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app',
    'herokuapp.com', 'blogspot.com', 'cloudfront.net', 'azurewebsites.net',
    'web.app', 'firebaseapp.com', 'appspot.com', 'onrender.com', 'fly.dev'
  ]);
  // Fetch only same-site scripts or common public CDN hosts. A hostile page
  // cannot turn the extension worker into a general-purpose cross-site fetcher.
  const TRUSTED_SCRIPT_CDNS = new Set([
    'ajax.googleapis.com', 'www.googletagmanager.com', 'www.google-analytics.com',
    'connect.facebook.net', 'platform.twitter.com', 'cdn.jsdelivr.net',
    'cdnjs.cloudflare.com', 'code.jquery.com', 'unpkg.com', 'esm.sh', 'esm.run',
    'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com', 'cdn.tailwindcss.com',
    'static.cloudflareinsights.com'
  ]);

  function registeredDomain(hostname) {
    const labels = String(hostname || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
    if (labels.length < 2) return labels.join('.');
    const lastTwo = labels.slice(-2).join('.');
    return labels.slice(-(TWO_LABEL_PUBLIC_SUFFIXES.has(lastTwo) ? 3 : 2)).join('.');
  }

  function sameSiteHost(a, b) {
    const aLabels = a.split('.');
    const bLabels = b.split('.');
    const aSuffix = aLabels.slice(-2).join('.');
    const bSuffix = bLabels.slice(-2).join('.');
    if (TENANT_SUFFIXES.has(aSuffix) || TENANT_SUFFIXES.has(bSuffix)) {
      if (aSuffix !== bSuffix) return false;
      if (aLabels.length < 3 || bLabels.length < 3) return a === b;
      return aLabels.slice(-3).join('.') === bLabels.slice(-3).join('.');
    }
    return registeredDomain(a) === registeredDomain(b);
  }

  function trustedCdnHost(host) {
    return TRUSTED_SCRIPT_CDNS.has(host);
  }

  function allowedExternalScriptFetch(rawUrl, pageUrl, frameId = 0) {
    if (!Number.isInteger(frameId) || frameId !== 0) return false;
    let target, page;
    try { target = new URL(rawUrl); page = new URL(pageUrl); } catch { return false; }
    if (!['http:', 'https:'].includes(target.protocol) || !['http:', 'https:'].includes(page.protocol)) return false;
    if (page.protocol === 'https:' && target.protocol !== 'https:') return false;
    if (target.username || target.password || target.href.length > 2048) return false;
    const host = target.hostname.toLowerCase().replace(/\.$/, '');
    const pageHost = page.hostname.toLowerCase().replace(/\.$/, '');
    if (!host || host.length > 253 || !host.includes('.') || host.includes(':') || host.startsWith('[')) return false;
    if (!pageHost || !pageHost.includes('.') || pageHost.includes(':') || pageHost.startsWith('[')) return false;
    if (/^\d+(?:\.\d+){3}$/.test(host) || /^\d+$/.test(host)) return false;
    const labels = host.split('.');
    if (labels.some(label => !label || label.length > 63) || BLOCKED_SUFFIXES.has(labels[labels.length - 1])) return false;
    if (target.port && !['80', '443'].includes(target.port)) return false;
    if (!sameSiteHost(host, pageHost) && !trustedCdnHost(host)) return false;
    return true;
  }

  function createRateLimiter(maxRequests, windowMs, maxKeys = 2048) {
    if (!Number.isInteger(maxRequests) || maxRequests < 1 ||
        !Number.isFinite(windowMs) || windowMs < 1 ||
        !Number.isInteger(maxKeys) || maxKeys < 1) throw new Error('Invalid rate limiter settings.');
    const buckets = new Map();
    function prune(now) {
      for (const [key, bucket] of buckets) {
        if (now < bucket.startedAt || now - bucket.startedAt >= windowMs) buckets.delete(key);
      }
      while (buckets.size > maxKeys) buckets.delete(buckets.keys().next().value);
    }
    function allow(key, now = Date.now()) {
      if (!Number.isFinite(now)) return false;
      const id = String(key);
      prune(now);
      let bucket = buckets.get(id);
      if (!bucket || now < bucket.startedAt || now - bucket.startedAt >= windowMs) {
        bucket = { startedAt: now, count: 0 };
      }
      if (bucket.count >= maxRequests) {
        buckets.set(id, bucket);
        return false;
      }
      bucket.count++;
      buckets.set(id, bucket);
      return true;
    }
    function reset(key) { buckets.delete(String(key)); }
    return Object.freeze({ allow, reset });
  }

  const api = Object.freeze({ allowedExternalScriptFetch, registeredDomain, sameSiteHost, trustedCdnHost, createRateLimiter });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MarshScriptPolicy = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
