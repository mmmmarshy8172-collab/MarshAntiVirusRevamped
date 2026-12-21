const DEFAULT_DEFINITIONS_ORIGIN = 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Expose-Headers': 'Content-Length, ETag, Last-Modified',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer'
};

function response(body, status, extra = {}) {
  return new Response(body, {
    status,
    headers: { ...CORS, ...extra }
  });
}

function r2KeyForPath(pathname) {
  let match = pathname.match(/^\/source\/(MarshAntiVirus-[A-Za-z0-9._-]+\.zip)$/);
  if (match && !match[1].includes('..')) return `source/${match[1]}`;

  match = pathname.match(/^\/browser\/([A-Za-z0-9][A-Za-z0-9._-]*\.zip)$/);
  if (match && !match[1].includes('..')) return `browser/${match[1]}`;

  match = pathname.match(/^\/releases\/([A-Za-z0-9][A-Za-z0-9._-]*\.(?:exe|blockmap|yml|yaml|zip))$/i);
  if (match && !match[1].includes('..')) return `releases/${match[1]}`;

  if (pathname === '/metadata/latest.json') return 'metadata/latest.json';
  return null;
}

function contentTypeForKey(key) {
  if (key.endsWith('.json')) return 'application/json; charset=utf-8';
  if (key.endsWith('.yml') || key.endsWith('.yaml')) return 'text/yaml; charset=utf-8';
  if (key.endsWith('.exe') || key.endsWith('.zip') || key.endsWith('.blockmap')) return 'application/octet-stream';
  return 'application/octet-stream';
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return response(null, 204, { 'Access-Control-Max-Age': '86400' });
    }
    if (request.method !== 'GET') {
      return response('Method not allowed', 405, { Allow: 'GET, OPTIONS' });
    }

    // Preserve the existing live definition generator. This route proxies its
    // raw signed JSON unchanged; the hub never signs or modifies definitions.
    if (url.pathname === '/' || url.pathname === '/definitions/latest.json') {
      const origin = String(env.DEFINITIONS_ORIGIN || DEFAULT_DEFINITIONS_ORIGIN);
      let parsedOrigin;
      try { parsedOrigin = new URL(origin); } catch { return response('Definition origin is misconfigured', 500); }
      if (parsedOrigin.protocol !== 'https:' || parsedOrigin.hostname !== 'muddy-unit-9c45.mmmmarshy8172.workers.dev') {
        return response('Definition origin must be the configured HTTPS Marsh feed', 500);
      }

      try {
        const upstream = await fetch(parsedOrigin.href, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          redirect: 'error',
          cache: 'no-store',
          cf: { cacheTtl: 0, cacheEverything: false }
        });
        if (!upstream.ok) return response(`Definition origin returned HTTP ${upstream.status}`, 502, { 'Cache-Control': 'no-store' });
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
      } catch {
        return response('Could not reach the configured definition origin', 502, { 'Cache-Control': 'no-store' });
      }
    }

    const key = r2KeyForPath(url.pathname);
    if (!key) return response('Not found', 404, { 'Cache-Control': 'no-store' });
    if (!env.MARSH_UPDATES) return response('R2 binding MARSH_UPDATES is not configured', 500);

    try {
      const object = await env.MARSH_UPDATES.get(key);
      if (!object) return response('File not found', 404, { 'Cache-Control': 'no-store' });
      const headers = {
        ...CORS,
        'Content-Type': contentTypeForKey(key),
        'Content-Length': String(object.size),
        'ETag': object.httpEtag,
        'Cache-Control': key === 'metadata/latest.json' ? 'no-store' : 'public, max-age=300'
      };
      if (key !== 'metadata/latest.json') {
        const filename = key.split('/').pop().replace(/[\r\n"\\]/g, '_');
        headers['Content-Disposition'] = `attachment; filename="${filename}"`;
      }
      return new Response(object.body, { status: 200, headers });
    } catch {
      return response('Update storage request failed', 502, { 'Cache-Control': 'no-store' });
    }
  }
};
