'use strict';
// Read-only Authenticode evidence for Windows files. A valid signature alone
// is NOT a clean verdict: only a publisher thumbprint pinned in the signed
// definitions may suppress heuristic-only findings. Exact malware hashes win.
const { execFile } = require('child_process');
const os = require('os');
const path = require('path');
const NativeService = require('./nativeServiceClient');

const cache = new Map();
const CACHE_LIMIT = 2048;
const CACHE_MS = 10 * 60 * 1000;

function runPowerShell(file, timeout = 12000) {
  return new Promise(resolve => {
    const encodedPath = Buffer.from(path.resolve(file), 'utf16le').toString('base64');
    const script = [
      "$ErrorActionPreference='Stop'",
      "$p=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($env:MARSH_FILE_B64))",
      "$s=Get-AuthenticodeSignature -LiteralPath $p",
      "$thumb=''; if($s.SignerCertificate){$thumb=$s.SignerCertificate.Thumbprint}",
      "[pscustomobject]@{Status=[string]$s.Status;StatusMessage=[string]$s.StatusMessage;Thumbprint=[string]$thumb;Subject=[string]$(if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''})}|ConvertTo-Json -Compress"
    ].join(';');
    execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
      windowsHide: true, timeout, maxBuffer: 128 * 1024,
      env: { ...process.env, MARSH_FILE_B64: encodedPath }
    }, (error, stdout) => {
      if (error) return resolve({ status: 'Unavailable', error: String(error.message || error).slice(0, 300) });
      try {
        const start = stdout.indexOf('{'), end = stdout.lastIndexOf('}');
        if (start < 0 || end < start) throw new Error('No signature result was returned.');
        const parsed = JSON.parse(stdout.slice(start, end + 1));
        resolve({ status: parsed.Status || 'Unknown', statusMessage: parsed.StatusMessage || '', thumbprint: String(parsed.Thumbprint || '').replace(/\s+/g, '').toUpperCase(), subject: parsed.Subject || '' });
      } catch (parseError) { resolve({ status: 'Unavailable', error: parseError.message }); }
    });
  });
}

async function verify(file, options = {}) {
  if (process.platform !== 'win32') return { status: 'Unsupported', trusted: false };
  let st;
  try { st = await require('fs').promises.stat(file); }
  catch { return { status: 'Unavailable', trusted: false }; }
  const cacheKey = `${path.resolve(file).toLowerCase()}|${st.size}|${st.mtimeMs}|${options.catalogAware ? 'catalog' : 'generic'}`;
  const cached = cache.get(cacheKey);
  if (cached && Date.now() - cached.at < CACHE_MS) {
    const value = cached.value;
    return { ...value, trusted: value.status === 'Valid' && !!options.isTrustedPublisher?.(value.thumbprint) };
  }
  let value;
  // Windows driver packages are commonly catalog-signed rather than embedded-
  // signed. Get-AuthenticodeSignature checks the Windows catalog signature when
  // both catalog and embedded signatures are present, so use it for .sys audits.
  if (options.catalogAware) {
    value = await runPowerShell(file);
    value.verificationMethod = 'PowerShell Get-AuthenticodeSignature (catalog-aware)';
  } else {
    try {
      const native = await NativeService.verifyAuthenticode(file);
      if (native && native.available) {
        value = {
          status: native.status,
          statusMessage: native.status === 'Valid' ? 'WinVerifyTrust accepted the file under the cached-chain revocation policy.' : 'WinVerifyTrust did not establish trust.',
          thumbprint: native.thumbprint || '',
          subject: native.subject || '',
          verificationMethod: 'Native WinVerifyTrust service',
          trustStatus: native.trustStatus,
          revocationPolicy: native.revocationPolicy
        };
      }
    } catch { /* use explicit PowerShell fallback below */ }
    if (!value) {
      value = await runPowerShell(file);
      value.verificationMethod = 'PowerShell Get-AuthenticodeSignature fallback';
    }
  }
  cache.set(cacheKey, { at: Date.now(), value });
  if (cache.size > CACHE_LIMIT) cache.delete(cache.keys().next().value);
  return { ...value, trusted: value.status === 'Valid' && !!options.isTrustedPublisher?.(value.thumbprint) };
}

module.exports = { verify, clearCache: () => cache.clear() };
