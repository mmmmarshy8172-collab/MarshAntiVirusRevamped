'use strict';
const assert = require('assert');
const Policy = require('../browser-extension/script-policy');
const page = 'https://news.example.org/article';
assert.strictEqual(Policy.allowedExternalScriptFetch('https://news.example.org/app.js', page, 0), true, 'the exact page hostname is permitted');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://static.news.example.org/app.js', page, 0), false, 'unrelated subdomains are not assumed to share an owner');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://cdn.jsdelivr.net/npm/app.js', page, 0), true, 'recognized public CDN is permitted');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://assets.user.pages.dev/app.js', 'https://user.pages.dev/', 0), false, 'shared-host subdomains are not assumed to share an owner');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://user.pages.dev/app.js', 'https://user.pages.dev/', 0), true, 'exact hostname is permitted on shared hosting');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://evil-cdn.example.net/app.js', page, 0), false, 'arbitrary unrelated hosts are not fetched');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://tenant.jsdelivr.net/app.js', page, 0), false, 'unrecognized subdomains of trusted CDN hosts are not fetched');
assert.strictEqual(Policy.allowedExternalScriptFetch('http://cdn.example.org/app.js', page, 0), false, 'HTTPS pages cannot trigger HTTP script fetches');
assert.strictEqual(Policy.allowedExternalScriptFetch('http://news.example.org/app.js', 'http://news.example.org/', 0), true, 'HTTP page may inspect a script on the exact same hostname');
for (const url of [
  'http://localhost/a.js', 'http://router/a.js', 'http://127.0.0.1/a.js',
  'http://10.0.0.5/a.js', 'http://[::1]/a.js', 'http://service.local/a.js',
  'http://host.internal/a.js', 'http://service.corp/a.js', 'http://host.home/a.js',
  'https://cdn.example.org:8443/app.js', 'file:///etc/passwd',
  'https://user:pass@cdn.example.org/a.js'
]) assert.strictEqual(Policy.allowedExternalScriptFetch(url, page, 0), false, url);
assert.strictEqual(Policy.allowedExternalScriptFetch('https://cdn.jsdelivr.net/app.js', page, 2), false, 'subframes cannot ask the worker to fetch arbitrary scripts');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://cdn.jsdelivr.net/app.js', 'not a URL', 0), false);
const limiter = Policy.createRateLimiter(2, 1000, 4);
assert.strictEqual(limiter.allow(7, 100), true);
assert.strictEqual(limiter.allow(7, 200), true);
assert.strictEqual(limiter.allow(7, 300), false, 'a tab cannot exceed its request budget in one window');
assert.strictEqual(limiter.allow(8, 300), true, 'rate limits are independent per tab');
assert.strictEqual(limiter.allow(7, 1100), true, 'the request budget resets after its time window');
limiter.reset(7);
assert.strictEqual(limiter.allow(7, 1200), true, 'rate-limit state can be reset for a tab');
console.log('External script fetch policy tests passed.');
