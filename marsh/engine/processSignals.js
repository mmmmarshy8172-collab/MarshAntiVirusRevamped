'use strict';
// Read-only process-lineage signals. These are advisory indicators only: they
// never terminate, suspend, block, or quarantine a running process.
const OFFICE = new Set(['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'visio.exe', 'mspub.exe']);
const BROWSERS = new Set(['chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe']);
const EMAIL = new Set(['outlook.exe', 'thunderbird.exe', 'olk.exe']);
function base(value) { return String(value || '').split(/[\\/]/).pop().toLowerCase(); }
function analyze(rows) {
  if (!Array.isArray(rows)) return [];
  const byPid = new Map();
  for (const item of rows) {
    const pid = Number(item && item.pid);
    if (Number.isSafeInteger(pid) && pid > 0) byPid.set(pid, item);
  }
  const findings = [];
  for (const item of rows) {
    if (!item) continue;
    const name = base(item.name || item.file);
    const command = String(item.commandLine || '').slice(0, 5000);
    if (!command) continue;
    const ancestors = [];
    const seenPids = new Set();
    const ownPid = Number(item.pid);
    if (Number.isSafeInteger(ownPid) && ownPid > 0) seenPids.add(ownPid);
    let parentPid = Number(item.parentPid);
    // Follow a short, bounded ancestry chain. Process snapshots can contain
    // stale/reused PIDs or malformed links, so stop on missing nodes and cycles.
    for (let depth = 0; depth < 8; depth++) {
      if (!Number.isSafeInteger(parentPid) || parentPid <= 0 || seenPids.has(parentPid)) break;
      seenPids.add(parentPid);
      const ancestor = byPid.get(parentPid);
      if (!ancestor) break;
      ancestors.push(ancestor);
      parentPid = Number(ancestor.parentPid);
    }
    const parent = ancestors[0];
    const parentName = base(parent && (parent.name || parent.file));
    const launcherName = ancestors.map(row => base(row && (row.name || row.file)))
      .find(value => OFFICE.has(value) || BROWSERS.has(value) || EMAIL.has(value)) || parentName;
    const hasTrustedAppAncestor = OFFICE.has(launcherName) || BROWSERS.has(launcherName) || EMAIL.has(launcherName);
    const normalized = command.toLowerCase();
    const hasEncodedPowerShell = /(?:^|\s)-(?:e|en|enc|enco|encodedcommand)(?:\s|:)/i.test(command) && /[a-z0-9+/=]{40,}/i.test(command);
    let reason = '';
    if (name === 'powershell.exe' || name === 'pwsh.exe') {
      if (hasEncodedPowerShell && hasTrustedAppAncestor) {
        reason = 'Encoded PowerShell was started within an Office, browser, or email application process chain';
      } else if (/(?:^|\s)-windowstyle\s+hidden/i.test(command) && /(?:^|\s)-(?:enc|encodedcommand)\s/i.test(command) && /(?:downloadstring|invoke-expression|\biex\b)/i.test(command)) {
        reason = 'Hidden PowerShell combines encoded execution with download-and-execute indicators';
      }
    } else if (name === 'mshta.exe' && /https?:\/\//i.test(command)) {
      reason = 'MSHTA was launched with a remote URL';
    } else if (name === 'regsvr32.exe' && /scrobj\.dll/i.test(command) && /https?:\/\//i.test(command)) {
      reason = 'Regsvr32 was launched to load a remote scriptlet';
    } else if (name === 'rundll32.exe' && /(?:javascript:|vbscript:|url\.dll,FileProtocolHandler\s+https?:)/i.test(command)) {
      reason = 'Rundll32 was launched with a script protocol or remote URL handler';
    } else if ((name === 'wscript.exe' || name === 'cscript.exe') && hasTrustedAppAncestor && /\\(?:users\\[^\\]+\\downloads|users\\[^\\]+\\appdata\\local\\temp)\\/i.test(command)) {
      reason = 'A script host was launched within an Office, browser, or email application process chain with a script in a user-writable folder';
    }
    if (reason) findings.push({
      pid: Number(item.pid) || 0,
      process: String(item.name || name).slice(0, 260),
      parentPid: Number(item.parentPid) || 0,
      parent: String(parent && parent.name || parentName || 'Unknown').slice(0, 260),
      file: typeof item.file === 'string' ? item.file : '',
      reason,
      confidence: 'review-required'
    });
    if (findings.length >= 200) break;
  }
  return findings;
}
module.exports = { analyze };
