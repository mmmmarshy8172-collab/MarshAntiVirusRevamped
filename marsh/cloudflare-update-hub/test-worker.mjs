import assert from 'node:assert/strict';
import worker from './src/index.mjs';

const originalFetch = globalThis.fetch;
const definitionsText = JSON.stringify({ format: 'marsh-definition-bundle-v1', signature: 'test-only' });

globalThis.fetch = async (url, init) => {
  assert.equal(String(url), 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/');
  assert.equal(init.method, 'GET');
  return new Response(definitionsText, { status: 200, headers: { 'Content-Type': 'application/json' } });
};

try {
  const env = {
    DEFINITIONS_ORIGIN: 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/',
    MARSH_UPDATES: {
      async get(key) {
        assert.equal(key, 'source/MarshAntiVirus-0.5.6-Cloudflare-Source.zip');
        return { size: 8, httpEtag: '"test-etag"', body: new Blob(['zip-test']).stream() };
      }
    }
  };

  const feed = await worker.fetch(new Request('https://hub.example/definitions/latest.json'), env);
  assert.equal(feed.status, 200);
  assert.equal(feed.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(feed.headers.get('cache-control'), 'no-store, max-age=0');
  assert.equal(await feed.text(), definitionsText);

  const download = await worker.fetch(new Request('https://hub.example/source/MarshAntiVirus-0.5.6-Cloudflare-Source.zip'), env);
  assert.equal(download.status, 200);
  assert.equal(download.headers.get('content-disposition'), 'attachment; filename="MarshAntiVirus-0.5.6-Cloudflare-Source.zip"');
  assert.equal(await download.text(), 'zip-test');

  const hidden = await worker.fetch(new Request('https://hub.example/private/secret.pem'), env);
  assert.equal(hidden.status, 404);

  const write = await worker.fetch(new Request('https://hub.example/source/MarshAntiVirus-0.5.6-Cloudflare-Source.zip', { method: 'POST' }), env);
  assert.equal(write.status, 405);

  console.log('Cloudflare update-hub Worker tests passed.');
} finally {
  globalThis.fetch = originalFetch;
}
