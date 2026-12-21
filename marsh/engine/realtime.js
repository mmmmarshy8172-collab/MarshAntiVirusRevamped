'use strict';
// Best-effort folder monitoring. This is not a Windows filesystem minifilter and cannot
// guarantee interception before a process opens or executes a file.
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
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

const CANARY_PREFIX = '.~marsh-canary-';
function isCanaryPath(value) {
  const name = path.basename(String(value || ''));
  return name.startsWith(CANARY_PREFIX) && /^[a-f0-9]{16}\.docx$/i.test(name.slice(CANARY_PREFIX.length));
}
function ransom(directories, onAlert) {
  const watchers = [];
  const canaries = [];
  const times = [];
  let failed = 0;
  let lastAlert = 0;
  for (const directory of directories) {
    // Never adopt an existing fixed-name file as a trusted baseline. A fresh,
    // random name and random payload are created for this process session only.
    const file = path.join(directory, CANARY_PREFIX + crypto.randomBytes(8).toString('hex') + '.docx');
    try {
      const payload = Buffer.concat([Buffer.from('MARSH-SECURITY-DECOY\0', 'ascii'), crypto.randomBytes(2048)]);
      fs.writeFileSync(file, payload, { flag: 'wx', mode: 0o600 });
      const expected = sha(payload);
      if (process.platform === 'win32') execFile('attrib.exe', ['+h', file], { windowsHide: true });
      canaries.push({ file, expected, created: true });
      const watcher = fs.watch(directory, { recursive: true, persistent: true }, (eventType, name) => {
        if (!name) return;
        const now = Date.now();
        const changed = path.resolve(directory, String(name));
        if (changed === path.resolve(file)) {
          let intact = false;
          try { intact = sha(fs.readFileSync(file)) === expected; } catch {}
          if (!intact && now - lastAlert > 30000) {
            lastAlert = now;
            onAlert('A MarshAntiVirus decoy file was changed or removed in ' + directory);
          }
          return;
        }
        times.push(now);
        while (times.length && now - times[0] > 10000) times.shift();
        if (times.length > 150 && now - lastAlert > 60000) {
          lastAlert = now;
          onAlert('Unusual burst of file changes detected in ' + directory);
        }
      });
      watcher.on('error', () => { failed++; });
      watchers.push(watcher);
    } catch { failed++; }
  }
  const stop = () => {
    for (const watcher of watchers) watcher.close();
    // Remove only decoys created by this session, and only if still intact.
    for (const item of canaries) {
      try { if (sha(fs.readFileSync(item.file)) === item.expected) fs.unlinkSync(item.file); } catch {}
    }
  };
  stop.status = () => ({ watching: watchers.length, canaries: canaries.length, failed });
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

module.exports = { files, ransom, usb, CANARY_PREFIX, isCanaryPath };
