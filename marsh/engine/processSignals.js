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
    const parent = byPid.get(Number(item.parentPid));
    const parentName = base(parent && (parent.name || parent.file));
    const normalized = command.toLowerCase();
    const hasEncodedPowerShell = /(?:^|\s)-(?:e|en|enc|enco|encodedcommand)(?:\s|:)/i.test(command) && /[a-z0-9+/=]{40,}/i.test(command);
    let reason = '';
    if (name === 'powershell.exe' || name === 'pwsh.exe') {
      if (hasEncodedPowerShell && (OFFICE.has(parentName) || BROWSERS.has(parentName) || EMAIL.has(parentName))) {
        reason = 'Encoded PowerShell was started by an Office, browser, or email application';
      } else if (/(?:^|\s)-windowstyle\s+hidden/i.test(command) && /(?:^|\s)-(?:enc|encodedcommand)\s/i.test(command) && /(?:downloadstring|invoke-expression|\biex\b)/i.test(command)) {
        reason = 'Hidden PowerShell combines encoded execution with download-and-execute indicators';
      }
    } else if (name === 'mshta.exe' && /https?:\/\//i.test(command)) {
      reason = 'MSHTA was launched with a remote URL';
    } else if (name === 'regsvr32.exe' && /scrobj\.dll/i.test(command) && /https?:\/\//i.test(command)) {
      reason = 'Regsvr32 was launched to load a remote scriptlet';
    } else if (name === 'rundll32.exe' && /(?:javascript:|vbscript:|url\.dll,FileProtocolHandler\s+https?:)/i.test(command)) {
      reason = 'Rundll32 was launched with a script protocol or remote URL handler';
    } else if ((name === 'wscript.exe' || name === 'cscript.exe') && (OFFICE.has(parentName) || BROWSERS.has(parentName) || EMAIL.has(parentName)) && /\\(?:users\\[^\\]+\\downloads|users\\[^\\]+\\appdata\\local\\temp)\\/i.test(command)) {
      reason = 'A script host was launched by an Office, browser, or email application with a script in a user-writable folder';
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
