'use strict';
// Best-effort folder monitoring. This is not a Windows filesystem minifilter and cannot
// guarantee interception before a process opens or executes a file.
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const { execFile, execFileSync } = require('child_process');
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

function files() {
  let watchers = [];
  const pending = new Map();
  let dropped = 0;
  function stop() {
    for (const watcher of watchers) watcher.close();
    watchers = [];
    for (const timer of pending.values()) clearTimeout(timer);
    pending.clear();
  }
  function start(directories, onFile, ignore = () => false) {
    stop();
    let failed = 0;
    for (const directory of directories) {
      try {
        const watcher = fs.watch(directory, { recursive: true, persistent: true }, (eventType, name) => {
          if (!name) return;
          const file = path.join(directory, String(name));
          if (ignore(file)) return;
          if (pending.has(file)) clearTimeout(pending.get(file));
          // Bound the debounce map: a runaway event storm must not exhaust memory.
          if (!pending.has(file) && pending.size >= 5000) { dropped++; return; }
          const timer = setTimeout(async () => {
            pending.delete(file);
            try {
              const first = await fsp.lstat(file);
              if (!first.isFile() || first.isSymbolicLink()) return;
              await new Promise(resolve => setTimeout(resolve, 700));
              const second = await fsp.lstat(file);
              if (!second.isFile() || second.isSymbolicLink()) return;
              // Ignore a file that is still being written; its final close/change event
              // should schedule another pass.
              if (first.size !== second.size || first.mtimeMs !== second.mtimeMs || first.ino !== second.ino) return;
              await Promise.resolve(onFile(file));
            } catch {}
          }, 800);
          pending.set(file, timer);
        });
        watcher.on('error', () => { failed++; });
        watchers.push(watcher);
      } catch { failed++; }
    }
    return { watching: watchers.length, failed, dropped };
  }
  return { start, stop, status: () => ({ watching: watchers.length, pending: pending.size, dropped }) };
}


/*
 * Best-effort whole-volume file observation. This is deliberately user-mode:
 * recursive fs.watch can overflow or fail on protected/unsupported paths, and
 * does not provide pre-execution enforcement or complete filesystem coverage.
 */
function volumeFiles(discoverVolumes, onFile, ignore = () => false, onStatus = () => {}) {
  const active = new Map();
  const pending = new Map();
  let dropped = 0, inspected = 0, callbackErrors = 0, stopped = false, refreshing = false;
  const MAX_PENDING = 5000;

  const snapshot = () => ({
    volumes: [...active.values()].map(v => ({
      deviceId: v.deviceId, root: v.root, driveType: v.driveType,
      watching: !!v.watcher, error: v.error || null
    })),
    pending: pending.size, dropped, inspected, callbackErrors,
    coverage: [...active.values()].filter(v => v.watcher).length,
    failed: [...active.values()].filter(v => !v.watcher).length
  });
  const publish = () => { try { onStatus(snapshot()); } catch {} };

  function schedule(root, file) {
    if (ignore(file)) return;
    if (pending.has(file)) clearTimeout(pending.get(file));
    if (!pending.has(file) && pending.size >= MAX_PENDING) { dropped++; publish(); return; }
    const timer = setTimeout(async () => {
      pending.delete(file);
      try {
        const first = await fsp.lstat(file);
        if (!first.isFile() || first.isSymbolicLink()) return;
        await new Promise(resolve => setTimeout(resolve, 700));
        const second = await fsp.lstat(file);
        if (!second.isFile() || second.isSymbolicLink()) return;
        if (first.size !== second.size || first.mtimeMs !== second.mtimeMs || first.ino !== second.ino) return;
        try { await onFile(file); inspected++; }
        catch { callbackErrors++; }
      } catch {}
      publish();
    }, 800);
    pending.set(file, timer);
  }

  async function refresh() {
    if (stopped || refreshing) return;
    refreshing = true;
    try {
      const result = await discoverVolumes({ includeRemovable: true });
      if (!result || !result.ok) {
        for (const volume of active.values()) volume.error = 'Volume discovery failed';
        publish();
        return;
      }
      const present = new Set((result.volumes || []).map(v => String(v.deviceId || '').toUpperCase()));
      for (const [id, volume] of active) {
        if (!present.has(id)) {
          try { volume.watcher?.close(); } catch {}
          active.delete(id);
        }
      }
      for (const item of result.volumes || []) {
        const id = String(item.deviceId || '').toUpperCase();
        const root = item.root;
        if (!/^[A-Z]:$/i.test(id) || typeof root !== 'string' || !/^[A-Z]:\\?$/.test(root)) continue;
        const existing = active.get(id);
        if (existing && existing.watcher) continue;
        const state = existing || { deviceId: id, root, driveType: item.driveType, watcher: null, error: null };
        state.root = root;
        state.driveType = item.driveType;
        try {
          const watcher = fs.watch(root, { recursive: true, persistent: true }, (_eventType, name) => {
            if (name === null || name === undefined) return;
            schedule(root, path.join(root, String(name)));
          });
          watcher.on('error', error => {
            state.error = String(error && error.message || error);
            state.watcher = null;
            try { watcher.close(); } catch {}
            publish();
          });
          watcher.on('close', () => {
            if (stopped) return;
            state.error = state.error || 'Watcher closed unexpectedly';
            state.watcher = null;
            publish();
          });
          state.watcher = watcher;
          state.error = null;
          active.set(id, state);
        } catch (error) {
          state.watcher = null;
          state.error = String(error && error.message || error);
          active.set(id, state);
        }
      }
    } catch (error) {
      for (const volume of active.values()) volume.error = String(error && error.message || error);
    } finally {
      refreshing = false;
      publish();
    }
  }

  refresh();
  const timer = setInterval(refresh, 15000);
  const stop = () => {
    stopped = true;
    clearInterval(timer);
    for (const volume of active.values()) { try { volume.watcher?.close(); } catch {} }
    active.clear();
    for (const timeout of pending.values()) clearTimeout(timeout);
    pending.clear();
    publish();
  };
  stop.status = snapshot;
  return stop;
}

const CANARY_PREFIX = '.~marsh-canary-';
function isCanaryPath(value) {
  const name = path.basename(String(value || ''));
  return name.startsWith(CANARY_PREFIX) && /^[a-f0-9]{16}\.docx$/i.test(name.slice(CANARY_PREFIX.length));
}
function ransom(directories, onAlert, onStatus = () => {}) {
  const watchers = [];
  const canaries = [];
  const timesByDirectory = new Map();
  let failed = 0, stopped = false;
  const lastCanaryAlertByFile = new Map();
  const lastBurstAlertByDirectory = new Map();

  const snapshot = () => ({
    watching: watchers.filter(item => !item.failed && !item.closed).length,
    canaries: canaries.length,
    failed
  });
  const publishStatus = () => { try { onStatus(snapshot()); } catch {} };
  const alert = message => { try { onAlert(message); } catch {} };

  for (const directory of [...new Set(directories.map(value => path.resolve(String(value))))]) {
    // Never adopt an existing fixed-name file as a trusted baseline. A fresh,
    // random name and random payload are created for this process session only.
    const file = path.join(directory, CANARY_PREFIX + crypto.randomBytes(8).toString('hex') + '.docx');
    try {
      const payload = Buffer.concat([Buffer.from('MARSH-SECURITY-DECOY\0', 'ascii'), crypto.randomBytes(2048)]);
      fs.writeFileSync(file, payload, { flag: 'wx', mode: 0o600 });
      const expected = sha(payload);
      if (process.platform === 'win32') {
        try { execFileSync('attrib.exe', ['+h', file], { windowsHide: true, stdio: 'ignore' }); } catch {}
      }
      canaries.push({ file, expected });
      const record = { watcher: null, failed: false, closed: false };
      const watcher = fs.watch(directory, { recursive: true, persistent: true }, (_eventType, name) => {
        if (!name) return;
        const now = Date.now();
        const changed = path.resolve(directory, String(name));
        if (changed === path.resolve(file)) {
          let intact = false;
          try { intact = sha(fs.readFileSync(file)) === expected; } catch {}
          const lastCanaryAlert = lastCanaryAlertByFile.get(changed) || 0;
          if (!intact && now - lastCanaryAlert > 30000) {
            lastCanaryAlertByFile.set(changed, now);
            alert('A MarshAntiVirus decoy file was changed or removed in ' + directory);
          }
          return;
        }
        const key = path.resolve(directory);
        const history = timesByDirectory.get(key) || [];
        history.push(now);
        while (history.length && now - history[0] > 10000) history.shift();
        timesByDirectory.set(key, history);
        const lastBurstAlert = lastBurstAlertByDirectory.get(key) || 0;
        if (history.length > 150 && now - lastBurstAlert > 60000) {
          lastBurstAlertByDirectory.set(key, now);
          alert('Unusual burst of file changes detected in ' + directory);
        }
      });
      record.watcher = watcher;
      watchers.push(record);
      watcher.on('error', () => {
        if (!stopped && !record.failed && !record.closed) {
          record.failed = true;
          failed++;
          publishStatus();
        }
        try { watcher.close(); } catch {}
      });
      watcher.on('close', () => {
        if (!stopped && !record.failed && !record.closed) {
          record.failed = true;
          failed++;
          publishStatus();
        }
        record.closed = true;
      });
    } catch { failed++; }
  }

  const stop = () => {
    stopped = true;
    for (const item of watchers) {
      item.closed = true;
      try { item.watcher.close(); } catch {}
    }
    // Remove only decoys created by this session, and only if still intact.
    for (const item of canaries) {
      try { if (sha(fs.readFileSync(item.file)) === item.expected) fs.unlinkSync(item.file); } catch {}
    }
  };
  stop.status = snapshot;
  return stop;
}

function usb(onNew) {
  if (process.platform !== 'win32') return () => {};
  let known = null;
  let running = false;
  const tick = () => {
    if (running) return;
    running = true;
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2").DeviceID'],
      { windowsHide: true, timeout: 12000 }, (error, stdout) => {
        running = false;
        if (error) return;
        const current = new Set(stdout.split(/\r?\n/).map(value => value.trim()).filter(value => /^[A-Z]:$/i.test(value)));
        if (known) for (const drive of current) if (!known.has(drive)) onNew(drive + '\\');
        known = current;
      });
  };
  tick();
  const timer = setInterval(tick, 6000);
  return () => clearInterval(timer);
}

module.exports = { files, volumeFiles, ransom, usb, CANARY_PREFIX, isCanaryPath };
