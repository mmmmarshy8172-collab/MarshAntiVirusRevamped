'use strict';
const assert = require('assert');
const Policy = require('../browser-extension/script-policy');
const page = 'https://news.example.org/article';
assert.strictEqual(Policy.allowedExternalScriptFetch('https://cdn.example.org/app.js', page, 0), true);
assert.strictEqual(Policy.allowedExternalScriptFetch('http://cdn.example.org/app.js', page, 0), true);
for (const url of [
  'http://localhost/a.js', 'http://router/a.js', 'http://127.0.0.1/a.js',
  'http://10.0.0.5/a.js', 'http://[::1]/a.js', 'http://service.local/a.js',
  'http://host.internal/a.js', 'https://cdn.example.org:8443/app.js',
  'file:///etc/passwd', 'https://user:pass@cdn.example.org/a.js'
]) assert.strictEqual(Policy.allowedExternalScriptFetch(url, page, 0), false, url);
assert.strictEqual(Policy.allowedExternalScriptFetch('https://cdn.example.org/app.js', page, 2), false, 'subframes are not authorized to ask the worker to fetch arbitrary script URLs');
assert.strictEqual(Policy.allowedExternalScriptFetch('https://cdn.example.org/app.js', 'not a URL', 0), false);
console.log('External script fetch policy tests passed.');
