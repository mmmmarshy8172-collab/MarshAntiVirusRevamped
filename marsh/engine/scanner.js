'use strict';
// Supplemental scanner: SHA-256 signatures, bounded content inspection, heuristics and optional reputation.
// Heuristic findings are never treated as confirmed malware or automatically removed.
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { execFile } = require('child_process');
const defs = require('./defs');
const Archives = require('./archives');
const PE = require('./pe');
const Authenticode = require('./authenticode');
const MalwareAI = require('./malwareAi');

const EICAR = ['X5O!P%@AP[4\\PZX54(P^)7CC)7}', '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!', '$H+H*'].join('');
const EXE = new Set(['.exe', '.dll', '.scr', '.com', '.sys', '.cpl', '.msi', '.pif']);
const SCR = new Set(['.ps1', '.vbs', '.vbe', '.js', '.jse', '.bat', '.cmd', '.hta', '.wsf', '.sh']);
const DECOY = new Set(['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.pdf', '.txt', '.doc', '.docx', '.xls', '.xlsx', '.mp3', '.mp4', '.rtf']);
const SKIP = new Set(['winsxs', 'system volume information', '$windows.~bt', '$recycle.bin']);
const MAX_HASH_BYTES = 256 * 1024 * 1024;
const MAX_CONTENT_BYTES = 4 * 1024 * 1024;
const MAX_DEPTH = 64;
const MAX_ARCHIVE_DEPTH = 2;
const MAX_ARCHIVE_EXPANDED_BYTES = 64 * 1024 * 1024;
// Do not scan MarshAntiVirus's own application tree. This prevents the scanner
// from matching its own source and packaged runtime. Other folders (including
// similarly named files elsewhere) remain in scope.
const APP_ROOT = path.resolve(__dirname, '..');
function isAppPath(file) {
  try {
    const relative = path.relative(APP_ROOT, path.resolve(file));
    return relative === '' || (relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative));
  } catch { return false; }
}
const PAT = [
  [/powershell[^\r\n]{0,100}-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/i, 45, 'Runs an encoded PowerShell command'],
  [/IEX\s*\(?\s*\(?\s*New-Object\s+(System\.)?Net\.WebClient/i, 50, 'Downloads and executes code from the internet'],
  [/Invoke-Expression[^\r\n]{0,100}DownloadString/i, 50, 'Downloads and executes code from the internet'],
  [/FromBase64String[\s\S]{0,240}(Invoke-Expression|\bIEX\b)/i, 40, 'Decodes and executes hidden code'],
  [/certutil(?:\.exe)?[^\r\n]{0,50}-urlcache/i, 40, 'Uses certutil to retrieve remote content'],
  [/mshta(?:\.exe)?\s+(?:https?:|vbscript:)/i, 40, 'Runs a remote script through mshta'],
  [/WScript\.Shell[\s\S]{0,300}powershell/i, 35, 'Script launches PowerShell'],
  [/your (personal )?files (have been|are) encrypted/i, 50, 'Contains text commonly used in ransom notes'],
  [/vssadmin(?:\.exe)?\s+delete\s+shadows/i, 50, 'Attempts to delete Windows shadow copies'],
  [/bcdedit[^\r\n]{0,80}recoveryenabled\s+no/i, 45, 'Attempts to disable Windows recovery'],
  [/Add-MpPreference\s+-ExclusionPath|Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$?true/i, 50, 'Attempts to weaken Microsoft Defender']
];
// JavaScript needs different, execution-context-aware checks. The generic shell
// rules above can match their own regex/string literals inside developer tools
// (including this scanner), so they are intentionally not applied to .js files.
const JS_PAT = [
  [/\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(/i, 45, 'Executes decoded JavaScript content'],
  [/\bnew\s+Function\s*\([^)]{0,300}\)\s*\(/i, 45, 'Constructs and executes dynamic JavaScript code'],
  [/(?:fetch|https?\.get|axios\.get)\s*\([^)]{1,240}\)[\s\S]{0,240}\b(?:eval|new\s+Function)\s*\(/i, 50, 'Downloads content and executes it dynamically'],
  [/\b(?:require\s*\(\s*['"]child_process['"]|from\s+['"]child_process['"])[\s\S]{0,240}\b(?:exec|execSync|spawn)\s*\(\s*['"`](?:powershell|cmd(?:\.exe)?|wscript|cscript|mshta|rundll32|regsvr32|certutil)/i, 45, 'JavaScript launches a system command through a child process']
];

function shouldAutoQuarantine(result) {
  return !!(result && result.signatureMatch && !result.testSample &&
    typeof result.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(result.sha256));
}

function entropy(buf) {
  if (!buf.length) return 0;
  const counts = new Uint32Array(256);
  for (const b of buf) counts[b]++;
  let total = 0;
  for (const n of counts) if (n) { const p = n / buf.length; total -= p * Math.log2(p); }
  return total;
}

async function readPrefix(file, size) {
  const fd = await fsp.open(file, 'r');
  try {
    const buf = Buffer.alloc(Math.min(size, MAX_CONTENT_BYTES));
    const { bytesRead } = await fd.read(buf, 0, buf.length, 0);
    return buf.subarray(0, bytesRead);
  } finally { await fd.close(); }
}

function sha256(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(file);
    stream.on('error', reject);
    stream.on('data', chunk => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

function sha256Buffer(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

let vtNext = 0;
async function virusTotal(hash, key) {
  const at = Math.max(Date.now(), vtNext);
  vtNext = at + 16000;
  if (at > Date.now()) await new Promise(resolve => setTimeout(resolve, at - Date.now()));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch('https://www.virustotal.com/api/v3/files/' + hash, {
      headers: { 'x-apikey': key }, signal: controller.signal, redirect: 'error'
    });
    if (response.status === 404) return { known: false };
    if (!response.ok) return null;
    const json = await response.json();
    const stats = json && json.data && json.data.attributes && json.data.attributes.last_analysis_stats;
    if (!stats) return null;
    return { known: true, malicious: Number(stats.malicious || 0), harmless: Number(stats.harmless || 0), undetected: Number(stats.undetected || 0) };
  } catch { return null; }
  finally { clearTimeout(timer); }
}
let mbNext = 0;
const mbCache = new Map();
const mbPending = new Map();

async function malwareBazaar(hash, key) {
  if (!/^[a-f0-9]{64}$/i.test(hash) || !key) return null;

  const cached = mbCache.get(hash);
  if (cached && cached.expires > Date.now()) return cached.value;

  if (mbPending.has(hash)) return mbPending.get(hash);

  const request = (async () => {
    const at = Math.max(Date.now(), mbNext);
    mbNext = at + 1000;

    if (at > Date.now()) {
      await new Promise(resolve => setTimeout(resolve, at - Date.now()));
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);

    try {
      const response = await fetch('https://mb-api.abuse.ch/api/v1/', {
        method: 'POST',
        headers: {
          'Auth-Key': key,
          'Content-Type': 'application/x-www-form-urlencoded'
        },
        body: new URLSearchParams({
          query: 'get_info',
          hash
        }),
        signal: controller.signal,
        redirect: 'error'
      });

      if (!response.ok) return null;

      const json = await response.json();
      let value;

      if (json.query_status === 'ok' && Array.isArray(json.data)) {
        value = {
          known: true,
          signature: json.data[0]?.signature || null,
          tags: Array.isArray(json.data[0]?.tags)
            ? json.data[0].tags.slice(0, 20)
            : []
        };
      } else if (
        json.query_status === 'hash_not_found' ||
        json.query_status === 'no_results'
      ) {
        value = { known: false };
      } else {
        return null;
      }

      mbCache.set(hash, {
        value,
        expires: Date.now() + 5 * 60 * 1000
      });

      return value;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  })();

  mbPending.set(hash, request);

  try {
    return await request;
  } finally {
    mbPending.delete(hash);
  }
}
async function inspect(file, opt = {}) {
  if (isAppPath(file)) return null;
  const heur = opt.heur !== false;
  const doHash = opt.hash !== false;
  const maxHashBytes = Number.isFinite(opt.maxHashBytes) ? Math.max(0, opt.maxHashBytes) : MAX_HASH_BYTES;
  const result = {
    file, score: 0, reasons: [], sha256: null, size: 0,
    verdict: 'clean', signatureMatch: false, testSample: false,
    reputation: null, hashSkipped: false, hashSkipReason: null
  };
  const add = (points, reason) => { if (heur) { result.score += points; result.reasons.push(reason); } };

  let stat;
  try {
    stat = await fsp.lstat(file);
    if (!stat.isFile() || stat.isSymbolicLink()) return null;
  } catch { return null; }
  result.size = stat.size;
  if (stat.size === 0) return null;

  const name = path.basename(file);
  const ext = path.extname(name).toLowerCase();
  const isScript = SCR.has(ext);
  const isAutoRun = name.toLowerCase() === 'autorun.inf';
  const isExecutable = EXE.has(ext);

  // Read one bounded prefix first. For common small files this same buffer is
  // also the complete file, so content inspection and SHA-256 hashing share one
  // disk read instead of reopening the file multiple times.
  const body = await readPrefix(file, MAX_CONTENT_BYTES);
  const text = body.toString('latin1');
  const likelyPE = isExecutable || (opt.deepAudit && ext === '.sys') || (body[0] === 0x4d && body[1] === 0x5a);

  if (/\u202e/.test(name)) add(50, 'Filename uses a right-to-left override character');
  if (/\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|mp[34]|rtf)\s*\.(?:exe|scr|com|bat|cmd|js|vbs|ps1|pif)$/i.test(name)) {
    add(60, 'Filename uses a misleading double extension');
  }

  // Hash every reasonably sized regular file, not just executable extensions,
  // so exact signatures still match renamed payloads and suspicious documents.
  if (doHash && stat.size <= maxHashBytes) {
    try {
      result.sha256 = body.length === stat.size ? sha256Buffer(body) : await sha256(file);
      if (defs.has(result.sha256)) {
        result.signatureMatch = true;
        result.score = 100;
        result.reasons.push('Exact SHA-256 match in the configured malware definitions');
      }
    } catch { result.hashSkipped = true; result.hashSkipReason = 'SHA-256 could not be completed because the file could not be read consistently.'; }
  } else if (doHash) {
    result.hashSkipped = true;
    result.hashSkipReason = `File size (${stat.size.toLocaleString()} bytes) exceeds the configured SHA-256 scan limit (${maxHashBytes.toLocaleString()} bytes).`;
  } else {
    result.hashSkipped = true;
    result.hashSkipReason = 'SHA-256 scanning was disabled for this inspection.';
  }
  const eicarBytes = Buffer.from(EICAR, 'ascii');
  if (body.includes(eicarBytes)) {
    result.testSample = true;
    result.score = Math.max(result.score, 100);
    result.reasons.push('EICAR antivirus test string (harmless test sample)');
    // Only an exact, complete-file match is safe to auto-contain. A command
    // history or document that merely mentions EICAR must remain untouched.
    result.standaloneTestSample = stat.size === eicarBytes.length &&
      body.length === stat.size && body.equals(eicarBytes);
  }

  // Signed clean-file hashes are advisory allowlist entries, not a replacement
  // for malware signatures. Exact malware and EICAR detections take priority.
  if (result.sha256 && defs.isAllowlistedHash(result.sha256) && !result.signatureMatch && !result.testSample) {
    result.allowlisted = true;
    // A driver audit deliberately continues into content inspection even for
    // allowlisted hashes. An allowlist entry is provenance, not an exemption
    // from inspecting a kernel image.
    if (!opt.deepAudit) return null;
  }

  if (heur && likelyPE && body.length) {
    result.pe = PE.parse(body, stat.size);
    if (result.pe.valid) {
      const wx = result.pe.sections.filter(section => section.executable && section.writable);
      if (wx.length) add(15, 'PE contains a section marked both writable and executable (not proof of malware)');
      const highEntropyExecutable = result.pe.sections.filter(section => section.executable && section.entropy !== null && section.entropy >= 7.9);
      if (highEntropyExecutable.length >= 2) add(15, 'Multiple executable PE sections have very high entropy (possible packing; not proof of malware)');
    }
  }

  if (heur && likelyPE && body.length) {
    if (DECOY.has(ext)) add(55, 'Executable content has a document or media extension');
    if (['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'].every(s => text.includes(s))) {
      add(20, 'Contains process-injection API references (not proof that injection occurs)');
    }
    if (text.includes('SetWindowsHookEx') && text.includes('GetAsyncKeyState')) {
      add(15, 'Contains keyboard-hook API references (not proof of keylogging)');
    }
    if (entropy(body) > 7.75) add(10, 'Initial file content has high entropy (not proof of malware)');
    // File location alone is not evidence: legitimate installers and developer tools
    // commonly live in Downloads, AppData and temporary extraction folders.
  }

  if (heur && isScript) {
    const rules = ['.js', '.jse'].includes(ext) ? JS_PAT : PAT;
    for (const [pattern, points, reason] of rules) if (pattern.test(text)) add(points, reason);
  }
  // An autorun.inf that starts an installer is common on driver/recovery media.
  // Record no malware score for that fact alone; the referenced executable is
  // scanned independently and any strong evidence is evaluated on its own.
  if (isAutoRun && /^\s*(?:open|shellexecute|shell\\open\\command)\s*=/im.test(text)) {
    result.autorunEntry = true;
  }

  // A valid Authenticode signature is not inherently a clean verdict. Only
  // publisher thumbprints pinned by the signed bundle may suppress heuristics,
  // and even those pins never override an exact malware hash match.
  const shouldVerifySignature = opt.deepAudit ||
    (!result.signatureMatch && !result.testSample && result.score >= 40 && defs.getStatus().trustedPublishers > 0);
  if (shouldVerifySignature && ['.exe', '.dll', '.sys', '.scr', '.cpl', '.com'].includes(ext)) {
    result.authenticode = await Authenticode.verify(file, {
      isTrustedPublisher: defs.isTrustedPublisher,
      catalogAware: !!opt.deepAudit
    });
    if (result.authenticode.trusted) {
      result.trustedPublisherMatch = true;
      // In normal file scanning a signed publisher pin can suppress a
      // heuristic-only finding. Deep driver audits never suppress inspection:
      // the signed driver is still hashed, parsed and checked for indicators.
      if (!opt.deepAudit) {
        result.score = 0;
        result.reasons = [];
        return null;
      }
    }
  }

  // Reputation lookups are advisory only. They never trigger automatic deletion.
 // Third-party reputation is advisory only.
// It never triggers automatic quarantine.
if (
  result.sha256 &&
  !result.signatureMatch &&
  !result.testSample &&
  result.score >= 25
) {
  if (opt.vtKey) {
    result.reputation = await virusTotal(result.sha256, opt.vtKey);

    if (result.reputation?.known && result.reputation.malicious >= 3) {
      result.score = Math.max(result.score, 70);
      result.reasons.push(
        `VirusTotal reports ${result.reputation.malicious} malicious engine detections`
      );
    }
  }

  // MalwareBazaar is a user-triggered reputation lookup, never an automatic
  // side effect of bulk, real-time, archive, or startup scanning. This avoids
  // turning a local scan into high-volume third-party API traffic.
  if (opt.mbKey && opt.mbLookup === true) {
    result.malwareBazaar = await malwareBazaar(result.sha256, opt.mbKey);

    if (result.malwareBazaar?.known) {
      result.score = Math.max(result.score, 70);
      result.reasons.push(
        'MalwareBazaar identifies this file hash as a known malware sample'
      );
    }
  }
}

  result.ai = MalwareAI.classify(result);
  if (result.ai.available && result.ai.suspicious) {
    result.score = Math.max(result.score, 75);
    result.reasons.push('The locally installed, validated malware classifier marked this file for review');
  }

  if (result.signatureMatch) result.verdict = 'signature-match';
else if (result.testSample) result.verdict = 'test-sample';
else if (
  (result.reputation?.known && result.reputation.malicious >= 3) ||
  result.malwareBazaar?.known
) result.verdict = 'reputation-warning';
else if (result.score >= 40) result.verdict = 'suspicious';
else if (result.hashSkipped) result.verdict = 'incomplete';
else result.verdict = 'clean';

return opt.returnAssessment || result.score >= 40 || result.hashSkipped ? result : null;
}

// Inspect an entry directly from a bounded ZIP decompression buffer.

// Inspect an entry directly from a bounded ZIP decompression buffer. No files
// are extracted, and any confirmed signature match quarantines the containing
// archive only after its own complete SHA-256 has been verified.
async function inspectArchiveEntry(archiveFile, entry, opt = {}) {
  const body = entry.contents;
  const name = path.posix.basename(entry.name.replace(/\\/g, '/'));
  const ext = path.posix.extname(name).toLowerCase();
  const text = body.toString('latin1');
  const result = {
    file: archiveFile,
    displayFile: archiveFile + ' :: ' + entry.name,
    containerFile: archiveFile,
    archiveEntry: entry.name,
    score: 0,
    reasons: [],
    sha256: null,
    matchedContentSha256: null,
    size: body.length,
    verdict: 'clean',
    signatureMatch: false,
    testSample: false,
    reputation: null,
    hashSkipped: false
  };
  const add = (points, reason) => { if (opt.heur !== false) { result.score += points; result.reasons.push(reason); } };
  const hash = crypto.createHash('sha256').update(body).digest('hex');
  result.matchedContentSha256 = hash;
  if (opt.hash !== false && defs.has(hash)) {
    result.signatureMatch = true;
    result.score = 100;
    result.reasons.push('Archive member has an exact SHA-256 match in configured malware definitions');
  }
  if (body.includes(Buffer.from(EICAR, 'ascii'))) {
    result.testSample = true;
    result.score = Math.max(result.score, 100);
    result.reasons.push('EICAR antivirus test string (harmless test sample)');
  }
  if (defs.isAllowlistedHash(hash) && !result.signatureMatch && !result.testSample) return null;
  if (/\u202e/.test(name)) add(50, 'Archive member filename uses a right-to-left override character');
  if (/\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|mp[34]|rtf)\s*\.(?:exe|scr|com|bat|cmd|js|vbs|ps1|pif)$/i.test(name)) {
    add(60, 'Archive member filename uses a misleading double extension');
  }
  const isScript = SCR.has(ext);
  const likelyPE = EXE.has(ext) || (body[0] === 0x4d && body[1] === 0x5a);
  if (likelyPE && body.length) {
    if (DECOY.has(ext)) add(55, 'Executable content has a document or media extension');
    const head = body.subarray(0, MAX_CONTENT_BYTES);
    const headText = head.toString('latin1');
    if (['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'].every(v => headText.includes(v))) {
      add(20, 'Contains process-injection API references (not proof that injection occurs)');
    }
    if (headText.includes('SetWindowsHookEx') && headText.includes('GetAsyncKeyState')) {
      add(15, 'Contains keyboard-hook API references (not proof of keylogging)');
    }
    if (entropy(head) > 7.75) add(10, 'Initial file content has high entropy (not proof of malware)');
  }
  if (isScript) {
    const rules = ['.js', '.jse'].includes(ext) ? JS_PAT : PAT;
    for (const [pattern, points, reason] of rules) if (pattern.test(text)) add(points, reason);
  }
  if (result.signatureMatch) result.verdict = 'signature-match';
  else if (result.testSample) result.verdict = 'test-sample';
  else if (result.score >= 40) result.verdict = 'suspicious';
  else result.verdict = 'clean';
  return result.score >= 40 ? result : null;
}

function isZipCandidate(file, body) {
  return path.extname(file).toLowerCase() === '.zip' ||
    (body && body.length >= 4 && body[0] === 0x50 && body[1] === 0x4b &&
      [0x03, 0x05, 0x07].includes(body[2]));
}

async function* walk(root, ctx, depth = 0) {
  if (ctx.stop() || depth > MAX_DEPTH) return;
  let entries;
  try { entries = await fsp.readdir(root, { withFileTypes: true }); } catch { ctx.errors++; return; }
  for (const entry of entries) {
    if (ctx.stop()) return;
    const file = path.join(root, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (!SKIP.has(entry.name.toLowerCase())) yield* walk(file, ctx, depth + 1);
    } else if (entry.isFile()) yield file;
  }
}

async function scanArchiveBuffer(buffer, containerFile, output, budget, depth = 0, prefix = '') {
  if (depth > MAX_ARCHIVE_DEPTH || budget.expandedBytes >= MAX_ARCHIVE_EXPANDED_BYTES) {
    output.archiveEntriesSkipped++;
    return;
  }
  const result = await Archives.readZipBuffer(buffer, async entry => {
    if (budget.expandedBytes + entry.size > MAX_ARCHIVE_EXPANDED_BYTES) return false;
    budget.expandedBytes += entry.size;
    output.archiveEntriesInspected++;
    const finding = await inspectArchiveEntry(containerFile, entry, { hash: true, heur: budget.heur });
    if (finding) {
      finding.displayFile = containerFile + ' :: ' + prefix + entry.name;
      finding.file = containerFile;
      if (finding.signatureMatch) {
        budget.containerHash ||= sha256(containerFile);
        finding.sha256 = await budget.containerHash;
      }
      output.threats.push(finding);
    }
    if (depth < MAX_ARCHIVE_DEPTH && isZipCandidate(entry.name, entry.contents)) {
      await scanArchiveBuffer(entry.contents, containerFile, output, budget, depth + 1, prefix + entry.name + ' :: ');
    }
    return true;
  });
  output.archiveEntriesSkipped += result.skipped;
}

async function scanArchiveFile(file, output, heur) {
  const budget = { expandedBytes: 0, containerHash: null, heur };
  const result = await Archives.readZipEntries(file, async entry => {
    if (budget.expandedBytes + entry.size > MAX_ARCHIVE_EXPANDED_BYTES) return false;
    budget.expandedBytes += entry.size;
    output.archiveEntriesInspected++;
    const finding = await inspectArchiveEntry(file, entry, { hash: true, heur });
    if (finding) {
      finding.displayFile = file + ' :: ' + entry.name;
      finding.file = file;
      if (finding.signatureMatch) {
        budget.containerHash ||= sha256(file);
        finding.sha256 = await budget.containerHash;
      }
      output.threats.push(finding);
    }
    if (MAX_ARCHIVE_DEPTH > 0 && isZipCandidate(entry.name, entry.contents)) {
      await scanArchiveBuffer(entry.contents, file, output, budget, 1, entry.name + ' :: ');
    }
    return true;
  });
  output.archiveEntriesSkipped += result.skipped;
}

async function scan({ roots, full = false, hash = true, heur = true, vtKey = '', mbKey = '', maxHashBytes = MAX_HASH_BYTES, onProgress, stop = () => false, workers = 4 }) {
  const ctx = { stop, errors: 0 };
  const started = Date.now();
  async function* allFiles() {
    for (const root of roots || []) {
      if (stop()) return;
      let stat;
      try { stat = await fsp.lstat(root); } catch { ctx.errors++; continue; }
      if (stat.isSymbolicLink()) continue;
      if (stat.isFile()) yield root;
      else if (stat.isDirectory()) yield* walk(root, ctx);
    }
  }

  // Stream paths through workers rather than building a potentially huge array first.
  const iterator = allFiles();
  const output = { scanned: 0, threats: [], incomplete: 0, incompleteFiles: [], errors: 0, cancelled: false, ms: 0, archiveEntriesInspected: 0, archiveEntriesSkipped: 0 };
  const worker = async () => {
    for (;;) {
      if (stop()) { output.cancelled = true; return; }
      const next = await iterator.next();
      if (next.done) return;
      try {
        const finding = await inspect(next.value, { hash, heur, vtKey, mbKey, maxHashBytes, returnAssessment: true });
        output.scanned++;
        if (finding && finding.hashSkipped) {
          output.incomplete++;
          if (output.incompleteFiles.length < 25) output.incompleteFiles.push({
            file: next.value, size: finding.size, reason: finding.hashSkipReason || 'The full SHA-256 check was not completed.'
          });
        }
        if (finding && finding.score >= 40) output.threats.push(finding);
        let prefix = null;
        try { prefix = await readPrefix(next.value, 4); } catch {}
        if (!stop() && isZipCandidate(next.value, prefix)) {
          // Inspect ZIP members without extraction. Each level and aggregate
          // uncompressed bytes are bounded; nested archives are capped at depth 2.
          await scanArchiveFile(next.value, output, heur);
        }
      } catch { output.errors++; }
      if (onProgress) onProgress({ scanned: output.scanned, total: null, current: next.value, found: output.threats.length, archiveEntriesInspected: output.archiveEntriesInspected });
    }
  };
  const count = Math.max(1, Math.min(8, Number.isFinite(workers) ? Math.floor(workers) : 4));
  await Promise.all(Array.from({ length: count }, worker));
  output.errors += ctx.errors;
  output.ms = Date.now() - started;
  return output;
}

function quickRoots() {
  const home = os.homedir(), env = process.env;
  const roots = [path.join(home, 'Downloads'), path.join(home, 'Desktop'), path.join(home, 'Documents'), os.tmpdir()];
  // Avoid traversing the entire roaming profile; include only the actual Startup folder.
  if (env.APPDATA) roots.push(path.join(env.APPDATA, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'));
  if (env.LOCALAPPDATA) roots.push(path.join(env.LOCALAPPDATA, 'Temp'));
  if (env.ProgramData) roots.push(path.join(env.ProgramData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'));
  return [...new Set(roots)];
}

function discoverVolumes({ includeRemovable = true } = {}) {
  if (process.platform !== 'win32') {
    return Promise.resolve({ ok: true, volumes: [{ deviceId: '/', root: '/', driveType: 3, fileSystem: null, size: null, freeSpace: null }], errors: [] });
  }
  const driveTypes = includeRemovable ? '2,3' : '3';
  const command = [
    '$types = @(' + driveTypes + ')',
    '$rows = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DriveType -in $types } | ForEach-Object { [pscustomobject]@{ deviceId=$_.DeviceID; driveType=[int]$_.DriveType; fileSystem=$_.FileSystem; size=$_.Size; freeSpace=$_.FreeSpace } })',
    '$rows | ConvertTo-Json -Compress'
  ].join('; ');
  return new Promise(resolve => execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], {
    windowsHide: true, timeout: 15000, maxBuffer: 1024 * 1024
  }, (error, stdout, stderr) => {
    if (error) return resolve({ ok: false, volumes: [], errors: [String(stderr || error.message).slice(0, 500)] });
    try {
      const parsed = JSON.parse(stdout.trim() || '[]');
      const rows = Array.isArray(parsed) ? parsed : [parsed];
      const volumes = rows.filter(row => row && /^[A-Z]:$/i.test(row.deviceId || '')).map(row => ({
        deviceId: row.deviceId.toUpperCase(),
        root: row.deviceId.toUpperCase() + '\\',
        driveType: Number(row.driveType),
        fileSystem: row.fileSystem || null,
        size: row.size == null ? null : Number(row.size),
        freeSpace: row.freeSpace == null ? null : Number(row.freeSpace)
      }));
      resolve({ ok: true, volumes, errors: [] });
    } catch (parseError) {
      resolve({ ok: false, volumes: [], errors: ['Could not parse Windows volume inventory: ' + parseError.message] });
    }
  }));
}

function fixedDrives() {
  return discoverVolumes({ includeRemovable: false }).then(result =>
    result.ok ? result.volumes.map(volume => volume.root) : []
  );
}

module.exports = { scan, inspect, inspectArchiveEntry, quickRoots, fixedDrives, discoverVolumes, shouldAutoQuarantine, isAppPath, EICAR, MAX_HASH_BYTES, MAX_CONTENT_BYTES, MAX_ARCHIVE_DEPTH, MAX_ARCHIVE_EXPANDED_BYTES };
