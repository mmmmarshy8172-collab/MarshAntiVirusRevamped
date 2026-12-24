
'use strict';
const { app, BrowserWindow, ipcMain, dialog, Notification, Tray, Menu, nativeImage, clipboard, safeStorage, shell } = require('electron');
const path = require('path'), fs = require('fs'), os = require('os');
const { fileURLToPath } = require('url');
app.setName('MarshAntiVirus');
if (process.platform === 'win32') app.setAppUserModelId('com.marsh.antivirus');
if (!app.requestSingleInstanceLock()) { app.quit(); process.exit(0); }

const store = require('./engine/store'), defs = require('./engine/defs'), sc = require('./engine/scanner');
const Q = require('./engine/quarantine'), T = require('./engine/tools'), RT = require('./engine/realtime');
const SecretStore = require('./engine/secretStore');
const SafeStorageAdapters = require('./engine/electronSafeStorage');
const ProcessSignals = require('./engine/processSignals');
const NativeService = require('./engine/nativeServiceClient');

let win, tray, quitting = false, cancel = false, scanning = false, ud, secretStore, quarantineInitError = null;
let stopRealtime = () => {}; 
let stopRansom = () => {}, stopUsb = () => {};
// Suppress repeated automatic EICAR pop-ups for the same unchanged file during this app session.
// A changed file hash (or a different path) remains eligible for a fresh notification.
const eicarNotified = new Set();

const send = (ch, d) => {
  if (win && !win.isDestroyed()) win.webContents.send(ch, d);
};

const S = () => ({
  ...store.get().settings,
  vtKey: secretStore ? secretStore.get('vtKey') : '',
  mbKey: secretStore ? secretStore.get('mbKey') : ''
});

const icon = () => nativeImage.createFromPath(path.join(__dirname, 'assets', 'icon.png'));

function evt(kind, title, detail, popup) {
  store.log(kind, title, detail);
  send('event', { kind, title });
  if (popup && Notification.isSupported()) new Notification({ title, body: detail || '', icon: icon() }).show();
}

async function handle(r, auto) {
  const reasons = r.reasons.join('; ');
  const displayFile = r.displayFile || r.file;

  // Only a direct SHA-256 definition match is auto-contained.
  // Third-party reputation is advisory.
  if (sc.shouldAutoQuarantine(r)) {
    if (quarantineInitError) {
      evt('warn', 'Known malware match detected but quarantine is unavailable', `${displayFile}: the protected quarantine key could not be opened. The file was not changed.`, auto);
      return { quarantined: false, error: 'Quarantine is unavailable; the original file was left in place.' };
    }

    try {
      const item = await Q.add(r.file, reasons || 'Known malware signature', r.score, r.sha256);
      store.get().stats.threats++;
      evt('threat', 'Signature match quarantined', `${path.basename(displayFile)}: ${reasons}`, auto);
      return { quarantined: true, id: item.id };
    } catch (error) {
      evt('warn', 'Signature match could not be quarantined', `${displayFile}: ${error.message}`, auto);
      return { quarantined: false, error: error.message };
    }
  }

  if (r.testSample) {
    const eicarKey = `${path.resolve(String(r.file || displayFile))}:${r.sha256 || 'no-hash'}`;
    const notifyEicar = Boolean(auto && !eicarNotified.has(eicarKey));
    if (notifyEicar) {
      eicarNotified.add(eicarKey);
      // Bound memory use if many distinct test files are encountered.
      if (eicarNotified.size > 512) eicarNotified.delete(eicarNotified.values().next().value);
    }

    if (r.standaloneTestSample && r.sha256) {
      if (quarantineInitError) {
        evt('warn', 'Low-risk EICAR sample detected; quarantine unavailable', `${displayFile}: the protected quarantine key could not be opened. The file was not changed.`, notifyEicar);
        return { quarantined: false, risk: 'low', error: 'Quarantine is unavailable; the original file was left in place.' };
      }
      try {
        const item = await Q.add(r.file, 'EICAR antivirus test sample (Low Risk)', 10, r.sha256);
        store.get().stats.threats++;
        evt('info', 'Low-risk EICAR test sample quarantined', `${path.basename(displayFile)} was an exact standalone antivirus test file.`, notifyEicar);
        return { quarantined: true, id: item.id, risk: 'low' };
      } catch (error) {
        evt('warn', 'Low-risk EICAR sample could not be quarantined', `${displayFile}: ${error.message}`, notifyEicar);
        return { quarantined: false, risk: 'low', error: error.message };
      }
    }

    evt('info', 'EICAR test sample detected', `${path.basename(displayFile)} contains a harmless antivirus test string; mixed-use files are left untouched.`, notifyEicar);
    return { quarantined: false, risk: 'low' };
  } else {
    evt('warn', 'Potentially suspicious file', `${displayFile}: ${reasons}`, auto);
  }

  return { quarantined: false };
}

/* ---- shields ---- */
const wdirs = () => {
  const h = require('os').homedir();
  return [
    path.join(h, 'Downloads'),
    path.join(h, 'Desktop'),
    path.join(h, 'Documents'),
    require('os').tmpdir()
  ].filter(fs.existsSync);
};

async function shield(id, on) {
  const s = S().shields;

  if (id === 'realtime') {
    if (on) {
      const inventory = await sc.discoverVolumes({ includeRemovable: true });
      if (!inventory.ok || !inventory.volumes.length) throw new Error('No accessible fixed or removable volumes were discovered.');
      stopRealtime();
      let lastCoverage = '';
      stopRealtime = RT.volumeFiles(sc.discoverVolumes, async p => {
        const r = await sc.inspect(p, {
          heur: S().shields.heur,
          vtKey: S().vtKey,
          mbKey: S().mbKey
        }).catch(() => null);

        store.get().stats.files++;
        store.save();

        if (r && r.hashSkipped) evt('warn', 'File inspection incomplete', `${p}: ${r.hashSkipReason || 'Full SHA-256 inspection was not completed.'}`);
        if (r && r.score >= 40) await handle(r, true);
      }, p => sc.isAppPath(p) || RT.isCanaryPath(p), status => {
        const coverage = JSON.stringify(status.volumes);
        if (coverage !== lastCoverage) {
          lastCoverage = coverage;
          const failed = status.volumes.filter(v => !v.watching);
          evt(failed.length ? 'warn' : 'info', failed.length ? 'Partial volume observation' : 'Volume observation active',
            `${status.coverage} volume root(s) observed; ${failed.length} unavailable. This is best-effort user-mode monitoring, not complete filesystem or pre-execution protection.`);
        }
      });
    } else {
      stopRealtime();
    }
  } else if (id === 'ransom') {
    stopRansom();
    stopRansom = () => {};

    if (on) {
      const h = require('os').homedir();
      stopRansom = RT.ransom(
        ['Documents', 'Pictures', 'Desktop', 'Downloads', 'Music', 'Videos'].map(x => path.join(h, x)).filter(fs.existsSync),
        m => evt('threat', 'Possible ransomware activity', m, true),
        status => evt('warn', 'Ransomware monitor coverage reduced',
          status.watching + ' folder watcher(s) remain active; ' + status.failed + ' watcher(s) failed. This is a monitoring-coverage warning, not a ransomware verdict.')
      );

      const status = stopRansom.status();

      if (!status.watching || !status.canaries) {
        stopRansom();
        stopRansom = () => {};
        throw new Error('Ransomware activity monitoring could not create a decoy and watcher in the selected folders.');
      }

      if (status.failed) evt('warn', 'Partial ransomware-monitor coverage', `${status.canaries} decoy(s) and ${status.watching} watcher(s) active; ${status.failed} folder(s) could not be monitored.`);
    }
  } else if (id === 'usb') {
    stopUsb();
    stopUsb = () => {};

    if (on) stopUsb = RT.usb(drive => {
      const runUsbScan = async () => {
        evt('info', 'USB drive connected', 'Scanning ' + drive, true);

        const out = await sc.scan({
          roots: [drive],
          heur: S().shields.heur,
          vtKey: S().vtKey,
          mbKey: S().mbKey
        });

        store.get().stats.files += out.scanned;
        store.get().stats.scans++;
        store.save();

        for (const r of out.threats) await handle(r, true);

        evt(out.incomplete || out.archiveEntriesSkipped || out.errors ? 'warn' : 'info', 'USB scan finished', `${out.scanned} files inspected, ${out.threats.length} findings, ${out.incomplete} incomplete hash checks, ${out.archiveEntriesSkipped} archive entries skipped, ${out.errors} read errors`, true);
      };

      runUsbScan().catch(error => evt('warn', 'USB scan failed', `${drive}: ${error.message}`, true));
    });
  } else if (id === 'web') {
    throw new Error('Browser and scam protection is managed by the Marsh Web Protection browser extension. No desktop hosts-file blocking is performed.');
  } else if (id !== 'heur') {
    throw new Error('Unknown shield');
  }

  s[id] = !!on;
  store.save();
}

/* ---- IPC ---- */
function trustedFrame(event) {
  try {
    if (!event.senderFrame || event.senderFrame.parent) return false;

    const actual = path.resolve(fileURLToPath(event.senderFrame.url));
    const expected = path.resolve(path.join(__dirname, 'app', 'index.html'));

    return actual === expected;
  } catch {
    return false;
  }
}

const H = (channel, fn) => ipcMain.handle(channel, async (event, ...args) => {
  if (!trustedFrame(event)) return { ok: false, error: 'Untrusted application frame.' };

  try {
    return { ok: true, data: await fn(...args) };
  } catch (error) {
    return { ok: false, error: String(error && error.message || error) };
  }
});

H('stats', () => ({ ...store.get().stats, hashes: defs.count() }));
H('log', () => store.get().log.slice(0, 30));

H('settings:get', async () => {
  const { vtKeyProtected, vtKey, mbKeyProtected, mbKey, ...safeSettings } = store.get().settings;

  return {
    ...safeSettings,
    vtKeySet: !!S().vtKey,
    mbKeySet: !!S().mbKey,
    hashes: defs.count(),
    definitions: defs.getStatus(),
    domains: defs.blockedDomains().length
  };
});

H('settings:set', async p => {
  if (!p || typeof p !== 'object') throw new Error('Invalid settings.');

  const settings = store.get().settings;

  if (typeof p.signedFeedUrl === 'string') {
    const value = p.signedFeedUrl.trim().slice(0, 1000);

    if (value) {
      let parsed;
      try {
        parsed = new URL(value);
      } catch {
        throw new Error('Signed definition URL is invalid.');
      }

      if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
        throw new Error('Signed definition URL must use HTTPS and contain no embedded credentials.');
      }
    }

    if (value !== settings.signedFeedUrl) settings.lastSignedUpdate = 0;
    settings.signedFeedUrl = value;
  }

  if (typeof p.vtKey === 'string') {
    await secretStore.set('vtKey', p.vtKey);
  }

  if (typeof p.mbKey === 'string') {
    await secretStore.set('mbKey', p.mbKey);
  }

  store.save();
});

H('app:admin', () => T.isAdmin());
H('native-service:status', () => NativeService.status());
H('security:posture', () => T.securityPosture());
H('drivers:audit', () => T.driverAudit());
H('defender:status', () => T.defenderStatus());

H('defender:update', async () => {
  const result = await T.defenderUpdate();
  evt('info', 'Microsoft Defender definitions updated', result.SignatureUpdated || 'Windows reported the update request as complete');
  return result;
});

H('defender:scan', async (mode, target) => {
  const result = await T.defenderScan(mode, target);
  evt('info', 'Microsoft Defender scan request accepted', `${result.scanType} scan was handed to Windows Security.`);
  return result;
});

H('defender:enable-protection', async () => {
  const result = await T.enableDefenderProtection();
  evt('info', 'Microsoft Defender protections enabled', 'Real-time, behavior, script and Controlled Folder Access settings were verified in Windows.');
  return result;
});

H('defender:history', () => T.defenderHistory());
H('shield:get', () => S().shields);
H('realtime:status', () => stopRealtime.status ? stopRealtime.status() : { volumes: [], coverage: 0, pending: 0, dropped: 0, inspected: 0, callbackErrors: 0 });
H('ransom:status', () => stopRansom.status ? stopRansom.status() : { watching: 0, canaries: 0, failed: 0 });
H('shield:set', (id, on) => shield(id, on));
H('quar:status', () => ({ available: !quarantineInitError, error: quarantineInitError }));
H('quar:list', () => Q.list());

H('quar:add', async (file, reason, score, expectedHash) => {
  if (quarantineInitError) throw new Error('Quarantine is unavailable because its protected encryption key could not be opened. Existing quarantine data was left untouched.');
  if (typeof file !== 'string' || !path.isAbsolute(file)) throw new Error('Invalid file path.');

  const m = await Q.add(file, reason || 'Manually quarantined', score || 60, expectedHash || null);
  evt('threat', 'File quarantined', path.basename(file));
  return m.id;
});

H('quar:restore', async id => {
  if (quarantineInitError) throw new Error('Quarantine restore is unavailable because its protected encryption key could not be opened. Existing quarantine data was left untouched.');

  const to = await Q.restore(id);
  evt('info', 'File restored', to);
  return to;
});

H('quar:delete', async id => {
  await Q.remove(id);
  evt('info', 'Quarantined file deleted');
});

H('dlg:confirm', async (msg, detail) => (
  await dialog.showMessageBox(win, {
    type: 'warning',
    buttons: ['Cancel', 'Continue'],
    defaultId: 0,
    cancelId: 0,
    message: msg,
    detail
  })
).response === 1);

H('dlg:target', async () => {
  const r = await dialog.showOpenDialog(win, {
    title: 'Choose a folder or drive to scan',
    properties: ['openDirectory']
  });

  return r.canceled ? null : r.filePaths[0];
});

H('dlg:files', async () => {
  const r = await dialog.showOpenDialog(win, {
    properties: ['openFile', 'multiSelections']
  });

  return r.canceled ? [] : r.filePaths;
});

H('scan:cancel', () => {
  cancel = true;
});

H('processes:scan', async () => {
  if (scanning) throw new Error('Another scan is already running.');

  scanning = true;
  cancel = false;

  try {
    const processes = await T.runningProcesses();
    const processAlerts = ProcessSignals.analyze(processes);
    const byPath = new Map();

    for (const item of processes) {
      if (!item.file || !path.isAbsolute(item.file)) continue;

      const key = path.resolve(item.file).toLowerCase();

      if (!byPath.has(key)) byPath.set(key, { file: item.file, names: new Set() });
      byPath.get(key).names.add(item.name || 'Unknown process');
    }

    const roots = [...byPath.values()].map(item => item.file).filter(file => !sc.isAppPath(file));

    if (!roots.length) {
      if (processAlerts.length) evt('warn', 'Suspicious process behaviour needs review', `${processAlerts.length} process-lineage indicators were detected; no process was stopped.`);

      return {
        processes: processes.length,
        uniqueImages: 0,
        scanned: 0,
        errors: 0,
        threats: [],
        processAlerts
      };
    }

    const out = await sc.scan({
      roots,
      heur: S().shields.heur,
      vtKey: S().vtKey,
      mbKey: S().mbKey,
      workers: Math.min(4, Math.max(1, os.cpus().length - 1)),
      stop: () => cancel
    });

    store.get().stats.files += out.scanned;
    store.get().stats.scans++;
    store.save();

    const threats = [];

    for (const finding of out.threats) {
      const handled = await handle(finding, false);
      const key = path.resolve(finding.file).toLowerCase();

      threats.push({
        file: finding.file,
        displayFile: finding.displayFile || finding.file,
        processes: [...(byPath.get(key)?.names || [])],
        score: finding.score,
        reasons: finding.reasons,
        signatureMatch: finding.signatureMatch,
        testSample: finding.testSample,
        verdict: finding.verdict,
        ...handled
      });
    }

    if (processAlerts.length) evt('warn', 'Suspicious process behaviour needs review', `${processAlerts.length} process-lineage indicators were detected; no process was stopped.`);

    evt(
      threats.length || processAlerts.length ? 'warn' : 'ok',
      'Running application scan finished',
      `${out.scanned} unique executable images inspected; ${threats.length} file findings; ${processAlerts.length} process indicators; ${out.errors} read errors`
    );

    return {
      processes: processes.length,
      uniqueImages: roots.length,
      scanned: out.scanned,
      errors: out.errors,
      threats,
      processAlerts
    };
  } finally {
    scanning = false;
    store.save();
  }
});

H('attachments:scan', async files => {
  if (!Array.isArray(files) || !files.length || files.length > 50 || files.some(file => typeof file !== 'string' || !path.isAbsolute(file))) {
    throw new Error('Choose between 1 and 50 attachment files with the file picker.');
  }

  if (scanning) throw new Error('Another scan is already running.');

  const unique = [...new Set(files.map(file => path.resolve(file)))];

  for (const file of unique) {
    const stat = await fs.promises.lstat(file).catch(() => null);

    if (!stat || !stat.isFile() || stat.isSymbolicLink()) {
      throw new Error('An attachment is missing, a link, or not a regular file. Please select the files again.');
    }
  }

  scanning = true;
  cancel = false;

  try {
    const out = await sc.scan({
      roots: unique,
      heur: S().shields.heur,
      vtKey: S().vtKey,
      mbKey: S().mbKey,
      workers: Math.min(4, Math.max(1, os.cpus().length - 1)),
      stop: () => cancel
    });

    store.get().stats.files += out.scanned;
    store.get().stats.scans++;
    store.save();

    const threats = [];

    for (const finding of out.threats) {
      const handled = await handle(finding, false);

      threats.push({
        file: finding.file,
        displayFile: finding.displayFile || finding.file,
        score: finding.score,
        reasons: finding.reasons,
        sha256: finding.sha256,
        verdict: finding.verdict,
        signatureMatch: finding.signatureMatch,
        testSample: finding.testSample,
        quarantined: !!handled.quarantined,
        quarantineError: handled.error || null
      });
    }

    evt(threats.length || out.incomplete || out.archiveEntriesSkipped || out.errors ? 'warn' : 'ok', 'Email attachment scan finished',
      `${out.scanned} attachments inspected; ${threats.length} findings; ${out.incomplete} incomplete hash checks; ${out.archiveEntriesSkipped} archive entries skipped; ${out.errors} read errors`);

    return {
      scanned: out.scanned,
      incomplete: out.incomplete,
      incompleteFiles: out.incompleteFiles,
      archiveEntriesSkipped: out.archiveEntriesSkipped,
      archiveEntriesInspected: out.archiveEntriesInspected,
      errors: out.errors,
      cancelled: out.cancelled,
      ms: out.ms,
      threats
    };
  } finally {
    scanning = false;
    store.save();
  }
});

H('vpn:list', () => T.vpnProfiles());
H('vpn:connect', name => T.vpnConnect(name));
H('vpn:disconnect', name => T.vpnDisconnect(name));

H('vpn:settings', async () => {
  if (process.platform !== 'win32') throw new Error('Windows VPN settings are available on Windows only.');

  await shell.openExternal('ms-settings:network-vpn');
  return true;
});

H('privacy:audit', () => T.privacyAudit());

H('privacy:open', async capability => {
  if (process.platform !== 'win32') throw new Error('Windows privacy settings are available on Windows only.');

  const pages = {
    webcam: 'ms-settings:privacy-webcam',
    microphone: 'ms-settings:privacy-microphone'
  };

  if (!Object.prototype.hasOwnProperty.call(pages, capability)) {
    throw new Error('Unsupported privacy settings page.');
  }

  await shell.openExternal(pages[capability]);
  return true;
});

H('scan:start', async (mode, target) => {
  if (!['Quick scan', 'Full scan', 'Custom scan'].includes(mode)) throw new Error('Unsupported scan mode.');
  if (scanning) throw new Error('A scan is already running');

  scanning = true;
  cancel = false;

  try {
    const full = mode === 'Full scan';
    let volumeInventory = null;
    let roots;
    if (mode === 'Custom scan') roots = [target];
    else if (full) {
      volumeInventory = await sc.discoverVolumes({ includeRemovable: true });
      if (!volumeInventory.ok) throw new Error('Windows volume inventory failed; no scan was started. ' + volumeInventory.errors.join('; '));
      roots = volumeInventory.volumes.map(volume => volume.root);
      if (!roots.length) throw new Error('Windows reported no fixed or removable local volumes to scan.');
    } else roots = sc.quickRoots();

    if (mode === 'Custom scan' && (!target || typeof target !== 'string')) {
      throw new Error('No folder chosen');
    }

    let last = 0;

    const out = await sc.scan({
      roots,
      full,
      heur: S().shields.heur,
      vtKey: S().vtKey,
      mbKey: S().mbKey,
      workers: Math.max(2, Math.min(8, os.cpus().length || 4)),
      stop: () => cancel,
      onProgress: p => {
        const n = Date.now();

        if (n - last > 100) {
          last = n;
          send('scan:progress', p);
        }
      }
    });

    const st = store.get().stats;
    st.files += out.scanned;
    st.scans++;

    const threats = [];

    for (const r of out.threats) {
      threats.push({
        file: r.file,
        displayFile: r.displayFile || r.file,
        archiveEntry: r.archiveEntry || null,
        score: r.score,
        reasons: r.reasons,
        sha256: r.sha256,
        verdict: r.verdict,
        signatureMatch: r.signatureMatch,
        testSample: r.testSample,
        reputation: r.reputation,
        ...(await handle(r, false))
      });
    }

    evt(
      threats.length || out.incomplete || out.archiveEntriesSkipped || out.errors ? 'warn' : 'ok',
      out.cancelled ? 'Scan cancelled' : 'Scan finished',
      `${mode}: ${out.scanned} files, ${threats.length} findings, ${out.incomplete} incomplete hash checks, ${out.archiveEntriesSkipped} archive entries skipped, ${out.errors} read errors`
    );

    return {
      scanned: out.scanned,
      incomplete: out.incomplete,
      incompleteFiles: out.incompleteFiles,
      archiveEntriesSkipped: out.archiveEntriesSkipped,
      archiveEntriesInspected: out.archiveEntriesInspected,
      errors: out.errors,
      cancelled: out.cancelled,
      ms: out.ms,
      threats
    };
  } finally {
    scanning = false;
    store.save();
  }
});

H('tools:junk', clean => T.junk(T.junkDirs(), { clean }));

H('tools:shred', async files => {
  if (!Array.isArray(files) || files.length > 100 || files.some(f => typeof f !== 'string' || !path.isAbsolute(f))) {
    throw new Error('Choose up to 100 files using the file picker.');
  }

  let n = 0;

  for (const f of files) {
    await T.shred(f);
    n++;
  }

  evt('info', 'Files processed by overwrite utility', n + ' file(s)');
  return n;
});

H('tools:startup', () => T.startupList());
H('tools:startupSet', (scope, name, on) => T.startupSet(scope, name, on));
H('tools:pwned', pw => T.pwned(pw));

H('defs:signed', async () => {
  const url = S().signedFeedUrl;

  if (!url) throw new Error('Set a signed definition bundle HTTPS URL first.');

  const result = await defs.updateSignedBundle(url);
  const count = defs.blockedDomains().length;

  const now = Date.now();

  store.get().stats.defsUpdated = now;
  store.get().stats.blocklistUpdated = now;
  store.get().settings.lastSignedUpdate = now;
  store.save();

  evt('info', 'Signed threat definitions verified', `${result.hashes} malware hashes, ${result.allowlistHashes} allowlist hashes, ${count} blocked domains; sequence ${result.sequence}`);

  return { ...result, domains: count };
});

H('fw:status', () => T.firewallStatus());
H('fw:logging', (profile, logBlocked, logAllowed) => T.firewallSetLogging(profile, logBlocked, logAllowed));
H('fw:mode', i => T.netMode(i));
H('fw:list', () => S().blockedApps);

H('fw:block', async f => {
  const r = await T.blockApp(f);
  const L = store.get().settings.blockedApps;

  if (!L.find(x => x.name === r.name)) L.push(r);

  store.save();
  evt('block', 'App blocked', path.basename(f));
  return L;
});

H('fw:pick', async () => {
  const r = await dialog.showOpenDialog(win, {
    filters: [{ name: 'Programs', extensions: ['exe'] }],
    properties: ['openFile']
  });

  return r.canceled ? null : r.filePaths[0];
});

H('fw:unblock', async name => {
  await T.unblockApp(name);
  store.get().settings.blockedApps = store.get().settings.blockedApps.filter(x => x.name !== name);
  store.save();
});

H('clip:copy', t => {
  clipboard.writeText(String(t));

  setTimeout(() => {
    if (clipboard.readText() === String(t)) clipboard.clear();
  }, 20000);
});

/* ---- application release update check ---- */
const RELEASE_METADATA_URL = 'https://marsh-update-hub.mmmmarshy8172.workers.dev/metadata/latest.json';
let latestAppRelease = null;
function compareVersions(a, b) {
  const parse = value => {
    const match = String(value || '').trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/);
    return match ? match.slice(1, 4).map(Number) : null;
  };
  const left = parse(a), right = parse(b);
  if (!left || !right) return null;
  for (let i = 0; i < 3; i++) if (left[i] !== right[i]) return left[i] > right[i] ? 1 : -1;
  return 0;
}
async function checkApplicationUpdate() {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch(RELEASE_METADATA_URL, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: controller.signal
    });
    if (!response.ok) throw new Error('Update service returned HTTP ' + response.status + '.');
    const metadata = await response.json();
    if (!metadata || metadata.product !== 'MarshAntiVirus' || metadata.prerelease === true ||
        typeof metadata.version !== 'string' ||
        typeof metadata.releaseNotesUrl !== 'string' ||
        !/^https:\/\/github\.com\/[^/]+\/[^/]+\/releases\/tag\/[A-Za-z0-9._-]+$/.test(metadata.releaseNotesUrl)) {
      throw new Error('Update service returned invalid release metadata.');
    }
    const comparison = compareVersions(metadata.version, app.getVersion());
    if (comparison === null) throw new Error('The installed or published version format is invalid.');
    if (comparison > 0) {
      latestAppRelease = metadata;
      const message = 'Version ' + metadata.version + ' is available. You have ' + app.getVersion() + '.';
      evt('info', 'MarshAntiVirus update available', message, false);
      if (Notification.isSupported()) {
        const notice = new Notification({ title: 'MarshAntiVirus update available', body: message, icon: icon() });
        notice.on('click', () => shell.openExternal(metadata.releaseNotesUrl).catch(error => console.error('[MarshAntiVirus] Could not open release notes:', error)));
        notice.show();
      } else if (win && !win.isDestroyed()) {
        const choice = await dialog.showMessageBox(win, {
          type: 'info',
          buttons: ['View release', 'Later'],
          defaultId: 0,
          cancelId: 1,
          message: 'MarshAntiVirus ' + metadata.version + ' is available.',
          detail: 'Installed version: ' + app.getVersion() + '\nThe update will not be installed automatically.'
        });
        if (choice.response === 0) await shell.openExternal(metadata.releaseNotesUrl);
      }
    } else {
      latestAppRelease = metadata;
    }
  } catch (error) {
    console.warn('[MarshAntiVirus] Application update check failed:', error && error.message || error);
  } finally {
    clearTimeout(timeout);
  }
}

/* ---- periodic signed security-data refresh ---- */
async function updateConfiguredFeeds() {
  const settings = store.get().settings;
  const now = Date.now();
  const refreshInterval = 15 * 60 * 1000;

  if (!settings.signedFeedUrl || now - Number(settings.lastSignedUpdate || 0) < refreshInterval) return;

  try {
    const result = await defs.updateSignedBundle(settings.signedFeedUrl);
    const count = defs.blockedDomains().length;

    settings.lastSignedUpdate = now;
    store.get().stats.defsUpdated = now;
    store.get().stats.blocklistUpdated = now;
    store.save();

    evt('info', 'Signed threat definitions verified', `${result.hashes} malware hashes, ${result.allowlistHashes} allowlist hashes, ${count} blocked domains; sequence ${result.sequence}`);
  } catch (error) {
    evt('warn', 'Signed definition update rejected', error.message);
  }
}

/* ---- window and tray ---- */
function createWindow() {
  win = new BrowserWindow({
    width: 1240,
    height: 800,
    minWidth: 380,
    minHeight: 560,
    backgroundColor: '#000000',
    autoHideMenuBar: true,
    icon: icon(),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false
    }
  });

  win.removeMenu();
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-attach-webview', e => e.preventDefault());
  win.webContents.session.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  win.loadFile(path.join(__dirname, 'app', 'index.html'));
  win.webContents.on('will-navigate', e => e.preventDefault());

  win.on('close', e => {
    if (!quitting) {
      e.preventDefault();
      win.hide();
    }
  });
}

function createTray() {
  tray = new Tray(icon().resize({ width: 16, height: 16 }));
  tray.setToolTip('MarshAntiVirus');

  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open MarshAntiVirus', click: () => win.show() },
    {
      label: 'Quit',
      click: () => {
        quitting = true;
        app.quit();
      }
    }
  ]));

  tray.on('click', () => win.show());
}

app.on('second-instance', () => {
  if (win) {
    win.show();
    win.focus();
  }
});

app.on('before-quit', () => {
  quitting = true;

  try { stopRealtime(); } catch {}
  try { stopRansom(); } catch {}
  try { stopUsb(); } catch {}

  store.flush();
});

app.whenReady().then(async () => {
  ud = app.getPath('userData');
  store.init(ud);

  // Migrate the previous optional Windows hosts-file shield to the browser extension.
  // Only remove entries inside Marsh's own marked block; unrelated hosts entries are preserved.
  if (store.get().settings.shields.web) {
    try {
      await T.webSet(false, path.join(ud, 'blocklist.txt'), T.HOSTS);
      evt('info', 'Legacy browser blocklist removed', 'Marsh no longer edits the Windows hosts file for browser protection. Browser and scam protection is managed by the Chrome/Edge extension.');
    } catch (error) {
      evt('warn', 'Legacy browser blocklist needs cleanup', 'The old Marsh-marked Windows hosts entries could not be removed automatically. Other browser protection now runs only in the extension. Review the Windows hosts file if those legacy blocks remain. ' + error.message);
    }
    store.get().settings.shields.web = false;
    store.save();
  }

  const storageAdapters = SafeStorageAdapters.create(safeStorage);
  secretStore = SecretStore.create(store.get().settings, storageAdapters.credential);

  const credentialWarnings = await secretStore.init();

  store.save(); // Persist plaintext migration and safeStorage key rotation.

  for (const warning of credentialWarnings) {
    evt('warn', 'Credential storage warning', warning);
  }

  const definitionStatus = defs.init(path.join(ud, 'defs'));

  if (!definitionStatus.keyConfigured) {
    evt('warn', 'Signed definitions are not configured', definitionStatus.error);
  }

  try {
    await Q.init(path.join(ud, 'quarantine'), storageAdapters.quarantine);
  } catch (error) {
    quarantineInitError = String(error && error.message || error);
    console.error('[MarshAntiVirus] Quarantine initialization failed; data was not replaced:', quarantineInitError);
  }

  createWindow();
  createTray();

  if (quarantineInitError) {
    evt(
      'warn',
      'Quarantine unavailable',
      'The existing protected quarantine key could not be opened. Existing files were preserved; add and restore actions are disabled until the key is available. ' + quarantineInitError,
      true
    );
  }

  for (const id of ['realtime', 'ransom', 'usb']) {
    if (S().shields[id]) {
      shield(id, true).catch(e => {
        store.get().settings.shields[id] = false;
        store.save();
        evt('warn', 'Could not start ' + id + ' shield', e.message);
      });
    }
  }

  setTimeout(() => updateConfiguredFeeds().catch(error => evt('warn', 'Security-data update failed', error.message)), 5000);

  // Check the desktop application release independently of signed definition updates.
  setTimeout(() => checkApplicationUpdate(), 8000);

  const updateTimer = setInterval(
    () => updateConfiguredFeeds().catch(error => evt('warn', 'Security-data update failed', error.message)),
    15 * 60 * 1000
  );

  updateTimer.unref?.();

  const appUpdateTimer = setInterval(() => checkApplicationUpdate(), 6 * 60 * 60 * 1000);
  appUpdateTimer.unref?.();
}).catch(error => {
  console.error('[MarshAntiVirus] Fatal startup error:', error);

  try {
    dialog.showErrorBox('MarshAntiVirus could not start', String(error && error.message || error));
  } catch {}

  app.quit();
});
