import assert from 'node:assert/strict';
import worker from './src/index.mjs';

const originalFetch = globalThis.fetch;
const definitionsText = JSON.stringify({ format: 'marsh-definition-bundle-v1', signature: 'test-only' });
const githubRelease = {
  tag_name: 'v0.5.7',
  name: 'MarshAntiVirus 0.5.7',
  published_at: '2026-12-21T00:00:00Z',
  prerelease: false,
  html_url: 'https://github.com/mmmmarshy8172-collab/MarshAntiVirusRevamped/releases/tag/v0.5.7',
  assets: [
    { id: 17, name: 'MarshAntiVirus-0.5.7-Source.zip', size: 8, content_type: 'application/zip', download_count: 2, url: 'https://api.github.com/repos/mmmmarshy8172-collab/MarshAntiVirusRevamped/releases/assets/17' },
    { id: 18, name: 'MarshAntiVirus-Setup-0.5.7.exe', size: 4, content_type: 'application/octet-stream', download_count: 1, url: 'https://api.github.com/repos/mmmmarshy8172-collab/MarshAntiVirusRevamped/releases/assets/18' }
  ]
};
const calls = [];

globalThis.fetch = async (url, init = {}) => {
  const href = String(url);
  calls.push({ href, init });
  if (href === 'https://api.github.com/repos/mmmmarshy8172-collab/MarshAntiVirusRevamped/releases/latest') {
    assert.equal(new Headers(init.headers).get('authorization'), 'Bearer test-github-token');
    assert.equal(new Headers(init.headers).get('accept'), 'application/vnd.github+json');
    return new Response(JSON.stringify(githubRelease), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }
  if (href === 'https://api.github.com/repos/mmmmarshy8172-collab/MarshAntiVirusRevamped/releases/assets/17') {
    assert.equal(new Headers(init.headers).get('authorization'), 'Bearer test-github-token');
    assert.equal(new Headers(init.headers).get('accept'), 'application/octet-stream');
    return new Response(null, { status: 302, headers: { Location: 'https://release-assets.githubusercontent.com/marsh-source-test' } });
  }
  if (href === 'https://release-assets.githubusercontent.com/marsh-source-test') {
    assert.equal(new Headers(init.headers).has('authorization'), false, 'GitHub token must not be forwarded to the signed asset host');
    return new Response('zip-test', { status: 200, headers: { 'Content-Type': 'application/zip' } });
  }
  throw new Error(`Unexpected test fetch: ${href}`);
};

try {
  const env = {
    DEFINITIONS_SERVICE: {
      fetch: async (url, init = {}) => {
        assert.equal(String(url), 'https://definitions/definitions/latest.json');
        assert.equal(init.method, 'GET');
        return new Response(definitionsText, { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
    },
    GITHUB_OWNER: 'mmmmarshy8172-collab',
    GITHUB_REPO: 'MarshAntiVirusRevamped',
    GITHUB_TOKEN: 'test-github-token'
  };

  const feed = await worker.fetch(new Request('https://hub.example/definitions/latest.json'), env);
  assert.equal(feed.status, 200);
  assert.equal(feed.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(feed.headers.get('cache-control'), 'no-store, max-age=0');
  assert.equal(await feed.text(), definitionsText);

  const metadata = await worker.fetch(new Request('https://hub.example/metadata/latest.json'), env);
  assert.equal(metadata.status, 200);
  const metadataBody = await metadata.json();
  assert.equal(metadataBody.version, '0.5.7');
  assert.equal(metadataBody.assets.length, 2);
  assert.equal(metadataBody.installerDownloadUrl, 'https://hub.example/releases/MarshAntiVirus-Setup-0.5.7.exe');

  const download = await worker.fetch(new Request('https://hub.example/source/MarshAntiVirus-0.5.7-Source.zip'), env);
  assert.equal(download.status, 200);
  assert.equal(download.headers.get('content-disposition'), 'attachment; filename="MarshAntiVirus-0.5.7-Source.zip"');
  assert.equal(await download.text(), 'zip-test');

  const noToken = await worker.fetch(new Request('https://hub.example/metadata/latest.json'), { ...env, GITHUB_TOKEN: '' });
  assert.equal(noToken.status, 503);

  const hidden = await worker.fetch(new Request('https://hub.example/private/secret.pem'), env);
  assert.equal(hidden.status, 404);
  const traversal = await worker.fetch(new Request('https://hub.example/releases/%2e%2e%2fsecret.pem'), env);
  assert.equal(traversal.status, 404);
  const write = await worker.fetch(new Request('https://hub.example/source/MarshAntiVirus-0.5.7-Source.zip', { method: 'POST' }), env);
  assert.equal(write.status, 405);

  console.log('Cloudflare GitHub-release update-hub Worker tests passed.');
} finally {
  globalThis.fetch = originalFetch;
}
