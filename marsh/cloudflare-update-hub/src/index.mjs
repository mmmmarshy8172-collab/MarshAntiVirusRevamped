const DEFAULT_DEFINITIONS_ORIGIN = 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/definitions/latest.json';
const DEFAULT_GITHUB_OWNER = 'mmmmarshy8172-collab';
const DEFAULT_GITHUB_REPO = 'MarshAntiVirusRevamped';
const GITHUB_API_VERSION = '2022-11-28';
const MAX_RELEASE_ASSET_BYTES = 2 * 1024 * 1024 * 1024;

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Expose-Headers': 'Content-Length, ETag, Last-Modified',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer'
};

function response(body, status, extra = {}) {
  return new Response(body, { status, headers: { ...CORS, ...extra } });
}

function safeFilename(pathname) {
  let value;
  try { value = decodeURIComponent(pathname); } catch { return null; }
  if (!value || value.includes('/') || value.includes('\\') || value.includes('\0') || value === '.' || value === '..') return null;
  return value;
}

function assetRoute(pathname) {
  const match = pathname.match(/^\/(source|browser|releases)\/(.+)$/);
  if (!match) return null;
  const folder = match[1];
  const filename = safeFilename(match[2]);
  if (!filename || !/^MarshAntiVirus-[A-Za-z0-9._-]+\.(?:zip|exe|blockmap|yml|yaml)$/i.test(filename)) return null;
  if ((folder === 'source' || folder === 'browser') && !filename.toLowerCase().endsWith('.zip')) return null;
  return { folder, filename };
}

function attachmentName(filename) {
  return filename.replace(/[\r\n"\\]/g, '_');
}

function githubConfig(env) {
  const owner = String(env.GITHUB_OWNER || DEFAULT_GITHUB_OWNER);
  const repo = String(env.GITHUB_REPO || DEFAULT_GITHUB_REPO);
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(owner) || !/^[A-Za-z0-9_.-]{1,100}$/.test(repo)) {
    throw new Error('GitHub repository configuration is invalid.');
  }
  return { owner, repo };
}

async function githubJson(url, token) {
  const upstream = await fetch(url, {
    method: 'GET',
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': GITHUB_API_VERSION,
      'User-Agent': 'MarshAntiVirus-UpdateHub'
    },
    redirect: 'error'
  });
  if (!upstream.ok) {
    if (upstream.status === 404) throw Object.assign(new Error('No published GitHub release or matching release asset was found.'), { status: 404 });
    if (upstream.status === 401 || upstream.status === 403) throw Object.assign(new Error('GitHub rejected the update-hub credential or its read permission.'), { status: 502 });
    throw Object.assign(new Error(`GitHub release service returned HTTP ${upstream.status}.`), { status: 502 });
  }
  try { return await upstream.json(); }
  catch { throw Object.assign(new Error('GitHub returned invalid release metadata.'), { status: 502 }); }
}

async function latestRelease(env) {
  const token = String(env.GITHUB_TOKEN || '').trim();
  if (!token) throw Object.assign(new Error('The Cloudflare Worker secret GITHUB_TOKEN is not configured.'), { status: 503 });
  const { owner, repo } = githubConfig(env);
  const release = await githubJson(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/latest`, token);
  if (!release || !Array.isArray(release.assets) || typeof release.tag_name !== 'string') {
    throw Object.assign(new Error('The latest GitHub release has an unexpected format.'), { status: 502 });
  }
  return { release, token };
}

function metadataFor(release, origin) {
  const assets = release.assets
    .filter(asset => typeof asset.name === 'string' && /^MarshAntiVirus-[A-Za-z0-9._-]+\.(?:zip|exe|blockmap|yml|yaml)$/i.test(asset.name))
    .map(asset => ({
      name: asset.name,
      size: Number(asset.size) || 0,
      contentType: asset.content_type || 'application/octet-stream',
      downloadCount: Number(asset.download_count) || 0,
      downloadUrl: `${origin}/releases/${encodeURIComponent(asset.name)}`
    }));
  const version = release.tag_name.replace(/^v/i, '');
  return {
    product: 'MarshAntiVirus',
    version,
    tag: release.tag_name,
    name: release.name || release.tag_name,
    publishedAt: release.published_at || null,
    prerelease: !!release.prerelease,
    assets,
    sourceDownloadUrl: assets.find(asset => /source.*\.zip$/i.test(asset.name))?.downloadUrl || null,
    installerDownloadUrl: assets.find(asset => /setup.*\.exe$/i.test(asset.name))?.downloadUrl || null,
    releaseNotesUrl: typeof release.html_url === 'string' ? release.html_url : null
  };
}

async function downloadReleaseAsset(asset, token) {
  if (!asset || !Number.isSafeInteger(Number(asset.size)) || Number(asset.size) < 0 || Number(asset.size) > MAX_RELEASE_ASSET_BYTES) {
    throw Object.assign(new Error('Release asset size is invalid or exceeds the update-hub limit.'), { status: 413 });
  }
  if (typeof asset.url !== 'string' || !asset.url.startsWith('https://api.github.com/repos/')) {
    throw Object.assign(new Error('GitHub release asset URL is invalid.'), { status: 502 });
  }

  const first = await fetch(asset.url, {
    method: 'GET',
    headers: {
      Accept: 'application/octet-stream',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': GITHUB_API_VERSION,
      'User-Agent': 'MarshAntiVirus-UpdateHub'
    },
    redirect: 'manual'
  });

  if (first.status === 200) return first;
  if (first.status !== 302 && first.status !== 301 && first.status !== 303) {
    throw Object.assign(new Error(`GitHub asset download returned HTTP ${first.status}.`), { status: 502 });
  }

  const location = first.headers.get('location');
  let target;
  try { target = new URL(location); } catch { throw Object.assign(new Error('GitHub asset redirect is invalid.'), { status: 502 }); }
  if (target.protocol !== 'https:' || !(target.hostname === 'github.com' || target.hostname.endsWith('.githubusercontent.com'))) {
    throw Object.assign(new Error('GitHub asset redirect target was not an approved HTTPS host.'), { status: 502 });
  }

  // The signed release-asset URL is temporary. Do not forward the GitHub token
  // to it; only the short-lived redirect URL is used for this second request.
  const second = await fetch(target.href, { method: 'GET', redirect: 'error' });
  if (!second.ok) throw Object.assign(new Error(`GitHub release storage returned HTTP ${second.status}.`), { status: 502 });
  return second;
}

async function proxyDefinitions(env) {
  const origin = String(env.DEFINITIONS_ORIGIN || DEFAULT_DEFINITIONS_ORIGIN);
  let parsed;
  try { parsed = new URL(origin); } catch { return response('Definition origin is misconfigured', 500); }
  if (parsed.protocol !== 'https:' || parsed.hostname !== 'muddy-unit-9c45.mmmmarshy8172.workers.dev' || parsed.username || parsed.password) {
    return response('Definition origin must be the configured HTTPS Marsh feed', 500);
  }
  try {
    const upstream = await fetch(parsed.href, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'manual',
      cache: 'no-store'
    });
    if (upstream.status >= 300 && upstream.status < 400) {
      return response('Definition origin returned an unexpected redirect; refusing to follow it.', 502, { 'Cache-Control': 'no-store' });
    }
    if (!upstream.ok) {
      const upstreamBody = (await upstream.text()).slice(0, 240).replace(/[\r\n\t]+/g, ' ').trim();
      const ray = upstream.headers.get('cf-ray') || 'unavailable';
      console.error('Definition origin response:', upstream.status, parsed.href, ray, upstreamBody);
      return response(
        `Definition origin returned HTTP ${upstream.status}; cf-ray=${ray}; body=${upstreamBody || '(empty)'}`,
        502,
        { 'Cache-Control': 'no-store' }
      );
    }
    const upstreamType = upstream.headers.get('content-type') || '';
    if (!/^application\/json(?:\s*;|$)/i.test(upstreamType)) {
      return response('Definition origin did not return application/json', 502, { 'Cache-Control': 'no-store' });
    }
    return new Response(upstream.body, {
      status: 200,
      headers: {
        ...CORS,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store, max-age=0',
        'X-Marsh-Feed-Proxy': 'definitions'
      }
    });
  } catch (error) {
    console.error('Definition proxy fetch failed:', error?.name, error?.message);
    return response(
      `Definition fetch failed: ${String(error?.message || error).slice(0, 180)}`,
      502,
      { 'Cache-Control': 'no-store' }
    );
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return response(null, 204, { 'Access-Control-Max-Age': '86400' });
    if (request.method !== 'GET') return response('Method not allowed', 405, { Allow: 'GET, OPTIONS' });

    if (url.pathname === '/' || url.pathname === '/definitions/latest.json') return proxyDefinitions(env);

    try {
      if (url.pathname === '/metadata/latest.json') {
        const { release } = await latestRelease(env);
        return response(JSON.stringify(metadataFor(release, url.origin), null, 2) + '\n', 200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store, max-age=0'
        });
      }

      const requested = assetRoute(url.pathname);
      if (!requested) return response('Not found', 404, { 'Cache-Control': 'no-store' });

      const { release, token } = await latestRelease(env);
      const asset = release.assets.find(item => item.name === requested.filename);
      if (!asset) return response('File not found in the latest published GitHub release', 404, { 'Cache-Control': 'no-store' });
      const upstream = await downloadReleaseAsset(asset, token);
      const headers = {
        ...CORS,
        'Content-Type': asset.content_type || 'application/octet-stream',
        'Content-Length': String(asset.size),
        'Content-Disposition': `attachment; filename="${attachmentName(asset.name)}"`,
        'Cache-Control': 'public, max-age=300',
        'X-Content-Type-Options': 'nosniff'
      };
      return new Response(upstream.body, { status: 200, headers });
    } catch (error) {
      const status = Number(error.status) || 502;
      return response(String(error.message || 'Update service request failed').slice(0, 300), status, { 'Cache-Control': 'no-store' });
    }
  }
};
