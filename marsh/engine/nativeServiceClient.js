'use strict';
// Invokes a tiny native client that authenticates the named-pipe server against
// SCM state, service PID, executable path and SCM-configured LocalService account before IPC.
// The native endpoint only exposes read-only health and Authenticode operations.
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_PATH_UTF8_BYTES = 8192;

function parseJson(value) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_RESPONSE_BYTES) throw new Error('Native client response exceeded the size limit.');
  const parsed = JSON.parse(value.trim());
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid native service response.');
  return parsed;
}

function encodeFilePath(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file)) throw new Error('An absolute file path is required.');
  const resolved = path.resolve(file);
  const bytes = Buffer.from(resolved, 'utf8');
  if (!bytes.length || bytes.length > MAX_PATH_UTF8_BYTES || resolved.includes('\0')) throw new Error('The file path is too long or invalid.');
  return bytes.toString('base64');
}

function resolveClientPath(explicitPath) {
  if (explicitPath) return explicitPath;
  const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
  const protectedInstall = path.join(programFiles, 'MarshAntiVirus', 'Service', 'MarshProtectionClient.exe');
  if (fs.existsSync(protectedInstall)) return protectedInstall;
  // Machine-wide Electron installs keep this copy under the protected Program Files resources directory.
  if (process.resourcesPath) {
    const packagedBinary = path.join(process.resourcesPath, 'native-service', 'MarshProtectionClient.exe');
    if (fs.existsSync(packagedBinary)) return packagedBinary;
  }
  // Development-only fallback for local source-tree testing.
  const developmentBinary = path.join(__dirname, '..', 'native-service', 'bin', 'MarshProtectionClient.exe');
  return developmentBinary;
}

function createNativeServiceClient(options = {}) {
  const platform = options.platform || process.platform;
  const runFile = options.execFileImpl || execFile;
  const clientPath = resolveClientPath(options.clientPath);
  const timeoutMs = Number.isFinite(options.timeoutMs) ? Math.max(500, Math.min(options.timeoutMs, 15000)) : 7000;

  function execute(args) {
    if (platform !== 'win32') return Promise.resolve({ available: false, error: 'The native protection service is Windows-only.' });
    return new Promise(resolve => {
      runFile(clientPath, args, { windowsHide: true, timeout: timeoutMs, maxBuffer: MAX_RESPONSE_BYTES, encoding: 'utf8' }, (error, stdout, stderr) => {
        if (error) {
          resolve({ available: false, error: String((stderr || error.message || error).trim()).slice(0, 300) || 'Native service client failed.' });
          return;
        }
        try { resolve({ available: true, response: parseJson(stdout) }); }
        catch (parseError) { resolve({ available: false, error: String(parseError.message || parseError).slice(0, 300) }); }
      });
    });
  }

  async function status() {
    const result = await execute(['--status']);
    const value = result.response;
    return {
      available: !!result.available && value?.ok === true,
      running: !!result.available && value?.ok === true && value.state === 'running',
      service: value?.service === 'MarshProtectionService' ? value.service : 'MarshProtectionService',
      version: typeof value?.version === 'string' ? value.version.slice(0, 32) : null,
      capabilities: Array.isArray(value?.capabilities) ? value.capabilities.filter(x => typeof x === 'string').slice(0, 16) : [],
      error: result.error || (value?.ok === false ? 'Native service rejected the status request.' : null)
    };
  }

  async function verifyAuthenticode(file) {
    try { encodeFilePath(file); }
    catch (error) { return { available: false, status: 'Unavailable', trusted: false, error: error.message }; }
    const result = await execute(['--verify-authenticode', path.resolve(file)]);
    const value = result.response;
    if (!result.available || value?.ok !== true) return { available: false, status: 'Unavailable', trusted: false, error: result.error || value?.error || 'Native Authenticode verification is unavailable.' };
    return {
      available: true,
      status: value.status === 'Valid' ? 'Valid' : 'NotTrusted',
      thumbprint: String(value.thumbprint || '').replace(/\s+/g, '').toUpperCase(),
      subject: String(value.subject || '').slice(0, 512),
      trustStatus: Number.isInteger(value.trustStatus) ? value.trustStatus : null,
      verificationMethod: value.method === 'WinVerifyTrust' ? 'WinVerifyTrust' : 'Native service',
      revocationPolicy: String(value.revocationPolicy || '')
    };
  }

  return { status, verifyAuthenticode, clientPath };
}

const client = createNativeServiceClient();
module.exports = { encodeFilePath, createNativeServiceClient, status: client.status, verifyAuthenticode: client.verifyAuthenticode };
