
'use strict';
// Small JSON store for stats, activity log and settings.
const fs = require('fs'), path = require('path');

// Official Marsh signed-definition endpoint. The downloaded bundle is still
// accepted only after Ed25519 signature, expiry and anti-rollback checks.
const DEFAULT_SIGNED_FEED_URL = 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/';
let file = null, data = null, timer = null;

const DEF = () => ({
  stats: {
    schemaVersion: 2,
    threats: 0,
    files: 0,
    scans: 0,
    defsUpdated: null,
    blocklistUpdated: null
  },
  log: [],
  settings: {
    shields: {
      realtime: true,
      web: false,
      ransom: true,
      usb: true,
      heur: true
    },
    vtKey: '',
    signedFeedUrl: DEFAULT_SIGNED_FEED_URL,
    lastSignedUpdate: 0,
    blockedApps: []
  }
});

function init(dir) {
  fs.mkdirSync(dir, { recursive: true });
  file = path.join(dir, 'state.json');

  try {
    data = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    data = DEF();
  }

  const d = DEF();
  const previousStatsVersion = Number(data.stats && data.stats.schemaVersion || 0);

  data.stats = { ...d.stats, ...data.stats };

  if (previousStatsVersion < 2) {
    data.stats.threats = 0;
    data.stats.defsUpdated = null;
    data.stats.blocklistUpdated = null;
  }

  data.stats.schemaVersion = 2;
  data.log = data.log || [];

  data.settings = {
    ...d.settings,
    ...data.settings,
    shields: {
      ...d.settings.shields,
      ...(data.settings || {}).shields
    }
  };

  // Existing installations from builds that had no default feed receive the
  // official endpoint once. An explicitly configured non-empty URL is kept.
  if (typeof data.settings.signedFeedUrl !== 'string' || !data.settings.signedFeedUrl.trim()) {
    data.settings.signedFeedUrl = DEFAULT_SIGNED_FEED_URL;
  }

  // Remove obsolete unsigned feeds.
  // Keep mbKey and mbKeyProtected so SecretStore can migrate
  // and preserve credentials securely.
  delete data.settings.hashFeed;
  delete data.settings.hostsFeed;
  delete data.settings.lastHashUpdate;
  delete data.settings.lastMbUpdate;
  delete data.settings.lastHostsUpdate;
}

function flush() {
  try {
    fs.writeFileSync(file, JSON.stringify(data));
  } catch {}
}

function save() {
  clearTimeout(timer);
  timer = setTimeout(flush, 400);
}

function log(kind, title, detail) {
  data.log.unshift({
    t: Date.now(),
    kind,
    title,
    detail: detail || ''
  });

  if (data.log.length > 200) data.log.length = 200;
  save();
}

module.exports = { init, get: () => data, save, flush, log };
