'use strict';
// Cleaner, shredder, startup manager, breach check, web shield (hosts file), firewall.
const fs = require('fs'), fsp = fs.promises, path = require('path'), os = require('os'), crypto = require('crypto');
const { execFile, spawn } = require('child_process');
const PlatformSecurity = require('./platformSecurity');
const DriverAudit = require('./driverAudit');
const Scanner = require('./scanner');
const run = (c, a) => new Promise(res => execFile(c, a, { windowsHide: true, maxBuffer: 1 << 24, timeout: 15000 }, (e, o, er) => res({ ok: !e, out: o || '', err: (er || (e && e.message) || '').toString().trim() })));
const WIN = process.platform === 'win32';
const psQuote = value => "'" + String(value).replace(/'/g, "''") + "'";
function runPowerShell(script, timeout = 20000) {
  if (!WIN) return Promise.resolve({ ok: false, out: '', err: 'Windows only' });
  const encoded = Buffer.from(String(script), 'utf16le').toString('base64');
  return new Promise(resolve => execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
    { windowsHide: true, maxBuffer: 8 * 1024 * 1024, timeout },
    (error, stdout, stderr) => resolve({ ok: !error, out: stdout || '', err: String(stderr || (error && error.message) || '').trim() })));
}
function parseJsonOutput(text, fallback = null) {
  const trimmed = String(text || '').trim();
  if (!trimmed) return fallback;
  try { return JSON.parse(trimmed.replace(/^\uFEFF/, '')); }
  catch { throw new Error('Windows returned an unexpected PowerShell response.'); }
}


/* ---- junk cleaner ---- */
function junkDirs() {
  const e = process.env, L = [os.tmpdir()];
  if (e.LOCALAPPDATA) L.push(path.join(e.LOCALAPPDATA, 'Temp'), path.join(e.LOCALAPPDATA, 'CrashDumps'), path.join(e.LOCALAPPDATA, 'Microsoft', 'Windows', 'INetCache'));
  if (e.SystemRoot) L.push(path.join(e.SystemRoot, 'Temp'));
  return [...new Set(L)];
}
async function junk(dirs, { clean = false, minAge = 2 * 36e5 } = {}) {
  let bytes = 0, files = 0;
  async function rec(d) {
    let ents; try { ents = await fsp.readdir(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { await rec(p); if (clean) await fsp.rmdir(p).catch(() => {}); }
      else try {
        const s = await fsp.stat(p);
        if (Date.now() - s.mtimeMs < minAge) continue;
        if (clean) await fsp.unlink(p);
        bytes += s.size; files++;
      } catch {}
    }
  }
  for (const d of dirs) await rec(d);
  return { bytes, files };
}

/* ---- shredder (3 passes: random, random, zeros) ---- */
// Windows Node builds do not consistently expose matching inode values from
// lstat() and FileHandle.stat(). Use the volume + creation time there, while
// retaining the stronger device/inode identity check on POSIX.
function sameFileIdentity(a, b) {
  // Windows may report dev=0 for lstat() but a volume identifier for an
  // already-open handle. Its inode and creation time remain comparable.
  return WIN
    ? a.ino === b.ino && a.birthtimeMs === b.birthtimeMs
    : a.dev === b.dev && a.ino === b.ino;
}
async function shred(file, passes = 3) {
  const st = await fsp.lstat(file);
  if (!st.isFile() || st.isSymbolicLink()) throw new Error('Choose a regular file, not a link or directory.');
  const fd = await fsp.open(file, 'r+');
  try {
    const opened = await fd.stat();
    if (!sameFileIdentity(opened, st) || opened.size !== st.size || opened.mtimeMs !== st.mtimeMs) throw new Error('The selected file changed before it could be shredded.');
    const CH = 1 << 20, buf = Buffer.alloc(CH);
    for (let p = 0; p < passes; p++) {
      for (let o = 0; o < st.size; o += CH) {
        const n = Math.min(CH, st.size - o);
        if (p === passes - 1) buf.fill(0, 0, n); else crypto.randomFillSync(buf, 0, n);
        await fd.write(buf, 0, n, o);
      }
      await fd.sync();
    }
    await fd.truncate(0);
  } finally { await fd.close(); }
  const finalStat = await fsp.lstat(file);
  if (finalStat.isSymbolicLink() || !sameFileIdentity(finalStat, st)) throw new Error('The selected file changed before deletion; it was left in place.');
  const tmp = path.join(path.dirname(file), crypto.randomBytes(8).toString('hex'));
  await fsp.rename(file, tmp);
  await fsp.unlink(tmp);
}

/* ---- startup manager (Windows Run keys; disabled entries are parked, not lost) ---- */
const RUN = { HKCU: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', HKLM: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' };
const OFF = 'HKCU\\Software\\MarshAntiVirus\\DisabledStartup';
const parseReg = out => out.split(/\r?\n/).map(l => l.match(/^\s{4}(.+?)\s{4}REG_(?:EXPAND_)?SZ\s{4}(.*)$/)).filter(Boolean).map(m => ({ name: m[1], cmd: m[2] }));
async function startupList() {
  if (!WIN) return [];
  const L = [];
  for (const s of ['HKCU', 'HKLM']) { const r = await run('reg', ['query', RUN[s]]); if (r.ok) parseReg(r.out).forEach(x => L.push({ ...x, scope: s, enabled: true })); }
  const r = await run('reg', ['query', OFF]);
  if (r.ok) parseReg(r.out).forEach(x => { const i = x.name.indexOf('|'); L.push({ name: x.name.slice(i + 1), cmd: x.cmd, scope: x.name.slice(0, i), enabled: false }); });
  return L;
}
async function startupSet(scope, name, enable) {
  if (!WIN) throw new Error('Windows only');
  if (!RUN[scope]) throw new Error('Bad scope');
  const key = RUN[scope], tag = scope + '|' + name, from = enable ? OFF : key, to = enable ? key : OFF;
  const q = await run('reg', ['query', from, '/v', enable ? tag : name]);
  const m = parseReg(q.out)[0];
  if (!m) throw new Error('Entry not found');
  let r = await run('reg', ['add', to, '/v', enable ? name : tag, '/t', 'REG_SZ', '/d', m.cmd, '/f']);
  if (!r.ok) throw new Error(r.err || 'Could not write the registry (run as administrator)');
  r = await run('reg', ['delete', from, '/v', enable ? tag : name, '/f']);
  if (!r.ok) throw new Error(r.err);
}

/* ---- breach check: only the first 5 characters of the SHA-1 leave this PC ---- */
async function pwned(pw) {
  const value = String(pw);
  if (!value || value.length > 4096) throw new Error('Password input is empty or too long.');
  const hash = crypto.createHash('sha1').update(value).digest('hex').toUpperCase();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch('https://api.pwnedpasswords.com/range/' + hash.slice(0, 5), {
      headers: { 'Add-Padding': 'true' }, signal: controller.signal, redirect: 'error'
    });
    if (!response.ok) throw new Error('Breach service returned HTTP ' + response.status);
    const body = await response.text();
    if (body.length > 2 * 1024 * 1024) throw new Error('Breach service response was unexpectedly large.');
    for (const line of body.split(/\r?\n/)) {
      const [suffix, count] = line.split(':');
      if (suffix === hash.slice(5) && /^\d+$/.test(count || '')) return Number(count);
    }
    return 0;
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('Breach check timed out.');
    throw error;
  } finally { clearTimeout(timer); }
}


/* ---- Microsoft Defender integration (read-only status/history plus official scans/updates) ---- */
async function defenderStatus() {
  if (!WIN) throw new Error('Microsoft Defender status is available on Windows only.');
  const script = `
$ErrorActionPreference = 'Stop'
$s = Get-MpComputerStatus
$p = Get-MpPreference
[pscustomobject]@{
  AMServiceEnabled = [bool]$s.AMServiceEnabled
  AntivirusEnabled = [bool]$s.AntivirusEnabled
  RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  BehaviorMonitorEnabled = [bool]$s.BehaviorMonitorEnabled
  IoavProtectionEnabled = [bool]$s.IoavProtectionEnabled
  NISEnabled = [bool]$s.NISEnabled
  IsTamperProtected = [bool]$s.IsTamperProtected
  AntivirusSignatureLastUpdated = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('o') } else { $null }
  MAPSReporting = $p.MAPSReporting
  PUAProtection = $p.PUAProtection
  EnableNetworkProtection = $p.EnableNetworkProtection
  EnableControlledFolderAccess = $p.EnableControlledFolderAccess
} | ConvertTo-Json -Compress -Depth 3
`;
  const result = await runPowerShell(script, 20000);
  if (!result.ok) throw new Error(result.err || 'Could not read Microsoft Defender status.');
  const status = parseJsonOutput(result.out);
  const bool = value => value === true || String(value).toLowerCase() === 'true';
  return {
    serviceEnabled: bool(status.AMServiceEnabled),
    antivirusEnabled: bool(status.AntivirusEnabled),
    realTimeProtectionEnabled: bool(status.RealTimeProtectionEnabled),
    behaviorMonitoringEnabled: bool(status.BehaviorMonitorEnabled),
    ioavProtectionEnabled: bool(status.IoavProtectionEnabled),
    networkInspectionEnabled: bool(status.NISEnabled),
    tamperProtected: bool(status.IsTamperProtected),
    cloudProtectionLevel: Number(status.MAPSReporting ?? 0),
    puaProtection: Number(status.PUAProtection ?? 0),
    networkProtection: Number(status.EnableNetworkProtection ?? 0),
    controlledFolderAccess: Number(status.EnableControlledFolderAccess ?? 0),
    signatureUpdated: status.AntivirusSignatureLastUpdated ? new Date(status.AntivirusSignatureLastUpdated).toISOString() : null
  };
}

/* ---- read-only Windows kernel and platform security posture ---- */
async function securityPosture() {
  if (!WIN) throw new Error('Windows security posture assessment is available on Windows only.');
  const script = `
$ErrorActionPreference = 'Stop'
$secureBoot = $null
try { $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch {}
$tpmPresent = $null
$tpmReady = $null
try {
  $tpm = Get-Tpm -ErrorAction Stop
  $tpmPresent = [bool]$tpm.TpmPresent
  $tpmReady = [bool]$tpm.TpmReady
} catch {}
$deviceGuard = $null
try { $deviceGuard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root/Microsoft/Windows/DeviceGuard -ErrorAction Stop } catch {}
$securityServicesConfigured = $null
$securityServicesRunning = $null
if ($null -ne $deviceGuard) {
  $securityServicesConfigured = @($deviceGuard.SecurityServicesConfigured | ForEach-Object { [int]$_ })
  $securityServicesRunning = @($deviceGuard.SecurityServicesRunning | ForEach-Object { [int]$_ })
}
$vulnerableDriverBlocklist = $null
try {
  $ciConfig = Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config' -ErrorAction Stop
  if ($null -ne $ciConfig.VulnerableDriverBlocklistEnable) {
    $vulnerableDriverBlocklist = [int]$ciConfig.VulnerableDriverBlocklistEnable
  }
} catch {}
$controlledFolderAccess = $null
$defender = $null
$asrRules = $null
try {
  $preferences = Get-MpPreference -ErrorAction Stop
  $controlledFolderAccess = [int]$preferences.EnableControlledFolderAccess
  $ids = @($preferences.AttackSurfaceReductionRules_Ids)
  $actions = @($preferences.AttackSurfaceReductionRules_Actions)
  $asrRules = @()
  $ruleCount = [Math]::Min($ids.Count, $actions.Count)
  for ($i = 0; $i -lt $ruleCount -and $i -lt 256; $i++) {
    $asrRules += [pscustomobject]@{ id = [string]$ids[$i]; action = [int]$actions[$i] }
  }
  $defender = [pscustomobject]@{
    networkProtection = [int]$preferences.EnableNetworkProtection
    puaProtection = [int]$preferences.PUAProtection
    cloudProtectionLevel = [int]$preferences.MAPSReporting
    asrRules = $asrRules
  }
} catch {}
try {
  $status = Get-MpComputerStatus -ErrorAction Stop
  if ($null -eq $defender) { $defender = [pscustomobject]@{} }
  $defender | Add-Member -NotePropertyName serviceEnabled -NotePropertyValue ([bool]$status.AMServiceEnabled) -Force
  $defender | Add-Member -NotePropertyName antivirusEnabled -NotePropertyValue ([bool]$status.AntivirusEnabled) -Force
  $defender | Add-Member -NotePropertyName realTimeProtectionEnabled -NotePropertyValue ([bool]$status.RealTimeProtectionEnabled) -Force
  $defender | Add-Member -NotePropertyName behaviorMonitoringEnabled -NotePropertyValue ([bool]$status.BehaviorMonitorEnabled) -Force
  $defender | Add-Member -NotePropertyName ioavProtectionEnabled -NotePropertyValue ([bool]$status.IoavProtectionEnabled) -Force
  $defender | Add-Member -NotePropertyName tamperProtected -NotePropertyValue ([bool]$status.IsTamperProtected) -Force
} catch {}
$osCaption = $null
$osVersion = $null
$osBuild = $null
try {
  $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
  $osCaption = [string]$os.Caption
  $osVersion = [string]$os.Version
  $osBuild = [string]$os.BuildNumber
} catch {}
[pscustomobject]@{
  osCaption = $osCaption
  osVersion = $osVersion
  osBuild = $osBuild
  secureBoot = $secureBoot
  tpmPresent = $tpmPresent
  tpmReady = $tpmReady
  vbsStatus = if ($null -ne $deviceGuard) { [int]$deviceGuard.VirtualizationBasedSecurityStatus } else { $null }
  securityServicesConfigured = $securityServicesConfigured
  securityServicesRunning = $securityServicesRunning
  vulnerableDriverBlocklist = $vulnerableDriverBlocklist
  controlledFolderAccess = $controlledFolderAccess
  defender = $defender
} | ConvertTo-Json -Compress -Depth 6
`;
  const result = await runPowerShell(script, 30000);
  if (!result.ok) throw new Error(result.err || 'Could not read Windows security posture.');
  const raw = parseJsonOutput(result.out);
  if (!raw || typeof raw !== 'object') throw new Error('Windows returned an invalid security posture response.');
  return PlatformSecurity.normalize(raw);
}


async function driverAudit() {
  if (!WIN) throw new Error('Driver inventory and inspection are available on Windows only.');
  const script = `
$ErrorActionPreference = 'Stop'
function Resolve-DriverImagePath([string]$value) {
  if ([string]::IsNullOrWhiteSpace($value)) { return '' }
  $expanded = [Environment]::ExpandEnvironmentVariables($value.Trim())
  $m = [regex]::Match($expanded, '^\\s*"([^"]+\\.sys)"', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
  if (-not $m.Success) {
    $m = [regex]::Match($expanded, '^\\s*(.+?\\.sys)(?:\\s|$)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
  }
  if (-not $m.Success) { return '' }
  $candidate = $m.Groups[1].Value.Trim().Trim('"')
  if ($candidate.StartsWith('\\??\\', [System.StringComparison]::OrdinalIgnoreCase)) {
    $candidate = $candidate.Substring(4)
  }
  if ($candidate.StartsWith('\\SystemRoot\\', [System.StringComparison]::OrdinalIgnoreCase)) {
    $candidate = Join-Path $env:SystemRoot $candidate.Substring(12)
  } elseif ($candidate.StartsWith('System32\\', [System.StringComparison]::OrdinalIgnoreCase)) {
    $candidate = Join-Path $env:SystemRoot $candidate
  }
  try {
    if (-not [System.IO.Path]::IsPathRooted($candidate)) { return '' }
    return [System.IO.Path]::GetFullPath($candidate)
  } catch { return '' }
}

$pnpByPath = @{}
$pnpPackageRows = @()
$pnpAssociationAvailable = $true
try {
  $pnpDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop | Select-Object -First 1024)
  foreach ($p in $pnpDrivers) {
    $associatedFiles = @()
    try {
      $associatedFiles = @(Get-CimAssociatedInstance -InputObject $p -Association Win32_PnPSignedDriverCIMDataFile -ResultRole Dependent -ErrorAction Stop)
    } catch {}
    foreach ($associatedFile in $associatedFiles) {
      $imagePath = Resolve-DriverImagePath ([string]$associatedFile.Name)
      if ([string]::IsNullOrWhiteSpace($imagePath)) { continue }
      $key = $imagePath.ToLowerInvariant()
      $provider = [string]$p.DriverProviderName
      $signer = [string]$p.Signer
      $version = [string]$p.DriverVersion
      $infName = [string]$p.InfName
      $date = [string]$p.DriverDate
      $signedState = $null
      if ($null -ne $p.IsSigned) { $signedState = [bool]$p.IsSigned }
      if (-not $pnpByPath.ContainsKey($key)) {
        $pnpByPath[$key] = [pscustomobject]@{
          providers = @()
          signers = @()
          versions = @()
          infNames = @()
          driverDates = @()
          signedStates = @()
          deviceInstances = 0
        }
      }
      $meta = $pnpByPath[$key]
      if (-not [string]::IsNullOrWhiteSpace($provider) -and $meta.providers -notcontains $provider) { $meta.providers = @($meta.providers + $provider) }
      if (-not [string]::IsNullOrWhiteSpace($signer) -and $meta.signers -notcontains $signer) { $meta.signers = @($meta.signers + $signer) }
      if (-not [string]::IsNullOrWhiteSpace($version) -and $meta.versions -notcontains $version) { $meta.versions = @($meta.versions + $version) }
      if (-not [string]::IsNullOrWhiteSpace($infName) -and $meta.infNames -notcontains $infName) { $meta.infNames = @($meta.infNames + $infName) }
      if (-not [string]::IsNullOrWhiteSpace($date) -and $meta.driverDates -notcontains $date) { $meta.driverDates = @($meta.driverDates + $date) }
      if ($null -ne $signedState -and $meta.signedStates -notcontains $signedState) { $meta.signedStates = @($meta.signedStates + $signedState) }
      $meta.deviceInstances++
    }
  }
} catch { $pnpAssociationAvailable = $false }

$allRows = @()
$registeredPaths = @{}
$systemRows = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop)
foreach ($d in $systemRows) {
  $imagePath = Resolve-DriverImagePath ([string]$d.PathName)
  if ([string]::IsNullOrWhiteSpace($imagePath)) { continue }
  $key = $imagePath.ToLowerInvariant()
  $registeredPaths[$key] = $true
  $meta = $pnpByPath[$key]
  $providerValues = if ($null -ne $meta) { @($meta.providers) } else { @() }
  $signerValues = if ($null -ne $meta) { @($meta.signers) } else { @() }
  $versionValues = if ($null -ne $meta) { @($meta.versions) } else { @() }
  $dateValues = if ($null -ne $meta) { @($meta.driverDates) } else { @() }
  $infValues = if ($null -ne $meta) { @($meta.infNames) } else { @() }
  $signedValues = if ($null -ne $meta) { @($meta.signedStates) } else { @() }
  $allRows += [pscustomobject]@{
    name = [string]$d.Name
    displayName = [string]$d.DisplayName
    path = $imagePath
    state = [string]$d.State
    startMode = [string]$d.StartMode
    serviceType = [string]$d.ServiceType
    provider = if ($providerValues.Count -eq 1) { [string]$providerValues[0] } else { '' }
    providers = $providerValues
    signer = if ($signerValues.Count -eq 1) { [string]$signerValues[0] } else { '' }
    signers = $signerValues
    version = if ($versionValues.Count -eq 1) { [string]$versionValues[0] } else { '' }
    driverDate = if ($dateValues.Count -eq 1) { [string]$dateValues[0] } else { '' }
    infName = if ($infValues.Count -eq 1) { [string]$infValues[0] } else { '' }
    metadataAmbiguous = $providerValues.Count -gt 1 -or $signerValues.Count -gt 1
    pnpReportedSigned = if ($signedValues.Count -eq 1) { [bool]$signedValues[0] } else { $null }
    deviceInstances = if ($null -ne $meta) { [int]$meta.deviceInstances } else { 0 }
  }
}
# Include PnP package .sys images even when there is no active/registered
# Win32_SystemDriver service entry for that image.
foreach ($key in $pnpByPath.Keys) {
  if ($registeredPaths.ContainsKey($key)) { continue }
  $meta = $pnpByPath[$key]
  $imagePath = $key
  $providerValues = @($meta.providers)
  $signerValues = @($meta.signers)
  $versionValues = @($meta.versions)
  $dateValues = @($meta.driverDates)
  $infValues = @($meta.infNames)
  $signedValues = @($meta.signedStates)
  $allRows += [pscustomobject]@{
    name = [System.IO.Path]::GetFileName($imagePath)
    displayName = [System.IO.Path]::GetFileName($imagePath)
    path = $imagePath
    state = 'Not registered as a system driver service'
    startMode = 'Unknown'
    serviceType = 'PnP package image'
    provider = if ($providerValues.Count -eq 1) { [string]$providerValues[0] } else { '' }
    providers = $providerValues
    signer = if ($signerValues.Count -eq 1) { [string]$signerValues[0] } else { '' }
    signers = $signerValues
    version = if ($versionValues.Count -eq 1) { [string]$versionValues[0] } else { '' }
    driverDate = if ($dateValues.Count -eq 1) { [string]$dateValues[0] } else { '' }
    infName = if ($infValues.Count -eq 1) { [string]$infValues[0] } else { '' }
    metadataAmbiguous = $providerValues.Count -gt 1 -or $signerValues.Count -gt 1
    pnpReportedSigned = if ($signedValues.Count -eq 1) { [bool]$signedValues[0] } else { $null }
    deviceInstances = [int]$meta.deviceInstances
  }
}
$ordered = @($allRows | Sort-Object @{ Expression = { if ($_.state -eq 'Running') { 0 } else { 1 } } }, @{ Expression = { if ($_.startMode -in @('Boot','System')) { 0 } else { 1 } } }, name)
[pscustomobject]@{
  totalReported = $allRows.Count
  pnpAssociationAvailable = $pnpAssociationAvailable
  drivers = @($ordered | Select-Object -First 2048)
} | ConvertTo-Json -Compress -Depth 5
`;
  const result = await runPowerShell(script, 45000);
  if (!result.ok) throw new Error(result.err || 'Windows driver inventory could not be collected.');
  const raw = parseJsonOutput(result.out);
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.drivers)) {
    throw new Error('Windows returned an invalid driver inventory response.');
  }
  const inventory = DriverAudit.normalizeInventory(raw.drivers);
  const results = new Array(inventory.items.length);
  let cursor = 0;
  // Bound total full-file hashing for a manual audit. Every eligible image
  // still receives prefix/PE and signature inspection after the hash budget
  // is exhausted; those records remain explicitly incomplete, never clean.
  let remainingHashBudget = 2 * 1024 * 1024 * 1024;
  async function inspectWorker() {
    for (;;) {
      const index = cursor++;
      if (index >= inventory.items.length) return;
      const driver = inventory.items[index];
      if (!driver.path) {
        results[index] = DriverAudit.assess(driver, null);
        continue;
      }
      try {
        const before = await fsp.lstat(driver.path);
        if (!before.isFile() || before.isSymbolicLink()) {
          results[index] = DriverAudit.assess(driver, null);
          continue;
        }
        const perFileHashLimit = Math.min(Scanner.MAX_HASH_BYTES, remainingHashBudget);
        if (before.size <= perFileHashLimit) remainingHashBudget -= before.size;
        const scan = await Scanner.inspect(driver.path, {
          hash: true,
          heur: true,
          deepAudit: true,
          returnAssessment: true,
          maxHashBytes: perFileHashLimit
        });
        const after = await fsp.lstat(driver.path);
        if (!after.isFile() || after.isSymbolicLink() || before.size !== after.size ||
            before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) {
          results[index] = {
            ...DriverAudit.assess(driver, null),
            explanation: 'The driver file changed during inspection. Retry the read-only audit; no action was taken.',
            inspectionState: 'changed-during-inspection'
          };
          continue;
        }
        results[index] = DriverAudit.assess(driver, scan);
      } catch (error) {
        results[index] = {
          ...DriverAudit.assess(driver, null),
          inspectionError: String(error && error.message || error).slice(0, 300)
        };
      }
    }
  }
  await Promise.all(Array.from({ length: 3 }, () => inspectWorker()));
  const sorted = DriverAudit.sortForReview(results);
  const inventoryTruncated = inventory.truncated ||
    Number(raw.totalReported || 0) > raw.drivers.length;
  return {
    generatedAt: new Date().toISOString(),
    inventorySource: 'Windows Win32_SystemDriver plus exact Win32_PnPSignedDriverCIMDataFile binary associations',
    pnpAssociationAvailable: raw.pnpAssociationAvailable === true,
    totalReported: Number.isFinite(Number(raw.totalReported)) ? Number(raw.totalReported) : inventory.totalReported,
    returned: sorted.length,
    truncated: inventoryTruncated,
    items: sorted,
    summary: DriverAudit.summarize(sorted, Number(raw.totalReported) || inventory.totalReported,
      inventoryTruncated),
    notes: [
      'This audit inspects registered Windows driver service images and Plug-and-Play-associated .sys package binaries using exact WMI driver-to-file associations, local hashes, bounded PE inspection, and Windows catalog-aware signature status.',
      'PnP metadata is joined by exact binary path, not merely by matching a driver filename. Conflicting provider/signer metadata is marked ambiguous rather than trusted.',
      'Valid signatures and known publishers do not exempt driver contents from inspection.',
      'Unsigned, unfamiliar, old, or heuristic-flagged drivers are not automatically blocked, stopped, disabled, changed, or quarantined.',
      'The scan is not proof of safety and does not replace Windows Code Integrity, Microsoft Defender, or the Microsoft vulnerable-driver blocklist.'
    ]
  };
}

async function defenderUpdate() {
  if (!WIN) throw new Error('Microsoft Defender updates are available on Windows only.');
  const script = `$ErrorActionPreference = 'Stop'; Update-MpSignature -ErrorAction Stop; $s = Get-MpComputerStatus; [pscustomobject]@{ Updated = $true; SignatureUpdated = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('o') } else { $null } } | ConvertTo-Json -Compress`;
  const result = await runPowerShell(script, 90000);
  if (!result.ok) throw new Error(result.err || 'Microsoft Defender signature update failed.');
  return parseJsonOutput(result.out, { Updated: true });
}

async function defenderScan(mode, target = null) {
  if (!WIN) throw new Error('Microsoft Defender scans are available on Windows only.');
  const choices = { 'Quick scan': 'QuickScan', 'Full scan': 'FullScan', 'Custom scan': 'CustomScan' };
  const scanType = choices[mode];
  if (!scanType) throw new Error('Unsupported Microsoft Defender scan type.');
  let command = `Start-MpScan -ScanType ${scanType} -ErrorAction Stop`;
  let pathScanned = null;
  if (scanType === 'CustomScan') {
    if (typeof target !== 'string' || !path.isAbsolute(target)) throw new Error('Choose an absolute folder or file path for the custom scan.');
    const stat = await fsp.stat(target).catch(() => null);
    if (!stat || (!stat.isFile() && !stat.isDirectory())) throw new Error('The selected scan target no longer exists.');
    pathScanned = path.resolve(target);
    command += ` -ScanPath ${psQuote(pathScanned)}`;
  }
  const script = `$ErrorActionPreference = 'Stop'; ${command}; [pscustomobject]@{ Accepted = $true; ScanType = '${scanType}'; RequestedAt = (Get-Date).ToString('o'); ScanPath = ${pathScanned ? psQuote(pathScanned) : '$null'} } | ConvertTo-Json -Compress`;
  const result = await runPowerShell(script, 90000);
  if (!result.ok) throw new Error(result.err || 'Microsoft Defender did not accept the scan request. It may require administrator rights or may be managed by another security provider.');
  const payload = parseJsonOutput(result.out, { Accepted: true, ScanType: scanType });
  return { accepted: payload.Accepted === true, scanType: payload.ScanType, requestedAt: payload.RequestedAt || new Date().toISOString(), scanPath: payload.ScanPath || pathScanned };
}

async function defenderHistory() {
  if (!WIN) throw new Error('Microsoft Defender history is available on Windows only.');
  const script = `
$ErrorActionPreference = 'Stop'
$items = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 30 ThreatID, ThreatStatusID, ActionSuccess, InitialDetectionTime, LastThreatStatusChangeTime, ProcessName, Resources)
ConvertTo-Json -InputObject $items -Compress -Depth 4
`;
  const result = await runPowerShell(script, 30000);
  if (!result.ok) throw new Error(result.err || 'Could not read Microsoft Defender threat history.');
  const items = parseJsonOutput(result.out, []);
  const rows = Array.isArray(items) ? items : (items ? [items] : []);
  return rows.map(item => ({
    threatId: String(item.ThreatID ?? ''),
    statusId: Number(item.ThreatStatusID ?? 0),
    actionSuccess: item.ActionSuccess === true || String(item.ActionSuccess).toLowerCase() === 'true',
    detectedAt: item.InitialDetectionTime || null,
    statusChangedAt: item.LastThreatStatusChangeTime || null,
    process: item.ProcessName ? String(item.ProcessName).slice(0, 500) : '',
    resources: (Array.isArray(item.Resources) ? item.Resources : item.Resources ? [item.Resources] : []).slice(0, 8).map(x => String(x).slice(0, 1000))
  }));
}

async function enableDefenderProtection() {
  if (!WIN) throw new Error('Microsoft Defender protection controls are available on Windows only.');
  const script = `
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Administrator approval is required. Close Marsh, relaunch it with Run as administrator, and retry.'
}
$before = Get-MpPreference -ErrorAction Stop
$beforeCfa = [int]$before.EnableControlledFolderAccess
# Only enable protection. Existing protected-folder and allowed-app lists are
# not supplied or overwritten. Tamper Protection and other settings stay on.
Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false -RealTimeScanDirection Both -EnableControlledFolderAccess Enabled -ErrorAction Stop
$networkProtectionError = $null
try {
  Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop
} catch {
  $networkProtectionError = $_.Exception.Message
}
$after = Get-MpPreference -ErrorAction Stop
$status = Get-MpComputerStatus -ErrorAction Stop
$enabled = ([bool]$status.AntivirusEnabled) -and ([bool]$status.RealTimeProtectionEnabled) -and ([bool]$status.BehaviorMonitorEnabled) -and ([int]$after.EnableControlledFolderAccess -eq 1) -and (-not [bool]$after.DisableScriptScanning)
$result = [pscustomobject]@{
  enabled = $enabled
  antivirusEnabled = [bool]$status.AntivirusEnabled
  realTimeProtection = [bool]$status.RealTimeProtectionEnabled
  behaviorMonitoring = [bool]$status.BehaviorMonitorEnabled
  scriptScanning = -not [bool]$after.DisableScriptScanning
  controlledFolderAccess = [int]$after.EnableControlledFolderAccess
  networkProtection = [int]$after.EnableNetworkProtection
  networkProtectionError = if ($networkProtectionError) { [string]$networkProtectionError } else { $null }
  previousControlledFolderAccess = $beforeCfa
  tamperProtection = if ($null -ne $status.IsTamperProtected) { [bool]$status.IsTamperProtected } else { $null }
}
if (-not $enabled) { throw ('Windows did not confirm all requested protections. Result: ' + ($result | ConvertTo-Json -Compress)) }
$result | ConvertTo-Json -Compress
`;
  const result = await runPowerShell(script, 45000);
  if (!result.ok) {
    const detail = String(result.err || result.out || 'Windows did not confirm the requested protection settings.').slice(0, 800);
    throw new Error('Windows Defender protection could not be enabled or verified. Marsh did not disable Tamper Protection or change allowed-app lists. Check Windows Security or device policy, and keep Microsoft Defender enabled. ' + detail);
  }
  const payload = parseJsonOutput(result.out);
  if (!payload || payload.enabled !== true || payload.antivirusEnabled !== true || payload.controlledFolderAccess !== 1 ||
      payload.realTimeProtection !== true || payload.behaviorMonitoring !== true || payload.scriptScanning !== true) {
    throw new Error('Windows returned an incomplete protection status. Refresh the Windows security assessment before relying on this setting.');
  }
  return { enabled: true, antivirusEnabled: true, realTimeProtection: true, behaviorMonitoring: true, scriptScanning: true,
    controlledFolderAccess: 'enabled',
    networkProtection: Number(payload.networkProtection) === 1 ? 'enabled' : Number(payload.networkProtection) === 2 ? 'audit' : 'disabled-or-unavailable',
    networkProtectionError: String(payload.networkProtectionError || '').slice(0, 300),
    previousControlledFolderAccess: Number(payload.previousControlledFolderAccess),
    tamperProtection: payload.tamperProtection === true };
}

async function runningProcesses() {
  if (!WIN) throw new Error('Running executable inspection is available on Windows only.');
  // Command lines are held transiently in the main process for local pattern
  // analysis; they are never returned to the renderer or written to the event log.
  const script = `$ErrorActionPreference = 'Stop'; $items = @(Get-CimInstance Win32_Process | Select-Object -First 5000 ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine); ConvertTo-Json -InputObject $items -Compress -Depth 2`;
  const result = await runPowerShell(script, 45000);
  if (!result.ok) throw new Error(result.err || 'Could not enumerate running Windows processes.');
  const items = parseJsonOutput(result.out, []);
  const rows = Array.isArray(items) ? items : (items ? [items] : []);
  return rows.filter(item => item && Number(item.ProcessId) > 0)
    .map(item => ({
      pid: Number(item.ProcessId) || 0,
      parentPid: Number(item.ParentProcessId) || 0,
      name: String(item.Name || '').slice(0, 260),
      file: typeof item.ExecutablePath === 'string' && path.isAbsolute(item.ExecutablePath) ? item.ExecutablePath : '',
      commandLine: String(item.CommandLine || '').slice(0, 5000)
    })).slice(0, 5000);
}

/* ---- web shield: blocks known-bad domains through the hosts file ---- */
const HOSTS = WIN ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts') : '/etc/hosts';
const A = '# >>> MarshAntiVirus web shield >>>', B = '# <<< MarshAntiVirus web shield <<<';
function strip(t) { const i = t.indexOf(A), j = t.indexOf(B); return i >= 0 && j > i ? (t.slice(0, i) + t.slice(j + B.length)).replace(/\n{3,}/g, '\n\n') : t; }
function validDomain(value) {
  const domain = String(value || '').trim().toLowerCase();
  if (!domain || domain.length > 253 || domain === 'localhost' || domain === 'localhost.localdomain' ||
      domain.endsWith('.local') || domain.endsWith('.localdomain') || domain.endsWith('.internal')) return false;
  const labels = domain.split('.');
  return labels.length >= 2 && labels.every(label => label.length >= 1 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) && /^[a-z]{2,63}$/.test(labels[labels.length - 1]);
}
const MAX_HOSTS_DOMAINS = 30000;
async function readDomains(listFile) {
  const contents = await fsp.readFile(listFile, 'utf8').catch(() => '');
  const values = contents.split(/\r?\n/).map(value => value.trim().toLowerCase()).filter(Boolean);
  if (values.some(value => !validDomain(value))) throw new Error('Stored web blocklist contains an invalid domain; refusing to apply a partial list.');
  const domains = [...new Set(values)];
  if (domains.length > MAX_HOSTS_DOMAINS) throw new Error(`Stored web blocklist exceeds the ${MAX_HOSTS_DOMAINS.toLocaleString()}-domain hosts-file limit.`);
  return domains;
}
async function replaceFile(file, contents) {
  const suffix = process.pid + '-' + crypto.randomBytes(6).toString('hex');
  const temp = file + '.marsh-tmp-' + suffix;
  try {
    await fsp.writeFile(temp, contents, { encoding: 'utf8', flag: 'wx' });
    if (WIN) {
      // Node's rename can surface EPERM when replacing a protected, existing
      // Windows system file. Use .NET File.Replace (the Windows ReplaceFile API)
      // so the destination's ACL is retained and a same-directory backup exists
      // until replacement has completed. This still requires the caller to have
      // legitimate write/delete rights; it does not weaken the hosts-file ACL.
      const backup = file + '.marsh-backup-' + suffix;
      const script = [
        "$ErrorActionPreference = 'Stop'",
        '$source = ' + psQuote(temp),
        '$destination = ' + psQuote(file),
        '$backup = ' + psQuote(backup),
        'if (-not [System.IO.File]::Exists($source)) { throw "Temporary hosts file is missing." }',
        'if (-not [System.IO.File]::Exists($destination)) { throw "Original hosts file is missing; refusing an unbacked replacement." }',
        '[System.IO.File]::Replace($source, $destination, $backup, $true)',
        'if ([System.IO.File]::Exists($backup)) { [System.IO.File]::Delete($backup) }'
      ].join('; ');
      const result = await runPowerShell(script, 20000);
      if (!result.ok) {
        const detail = String(result.err || result.out || 'Windows ReplaceFile operation failed.').slice(0, 400);
        throw new Error('Windows could not safely replace the hosts file. Run the app elevated and check Windows security/hosts-file permissions. ' + detail);
      }
    } else {
      await fsp.rename(temp, file);
    }
  } catch (error) {
    await fsp.unlink(temp).catch(() => {});
    throw error;
  }
}
async function webSet(on, listFile, hosts = HOSTS, expectedDomains = null) {
  const original = await fsp.readFile(hosts, 'utf8');
  const clean = strip(original).replace(/\s+$/, '') + '\n';
  if (!on) { await replaceFile(hosts, clean); return 0; }
  const domains = await readDomains(listFile);
  if (!domains.length) throw new Error('No verified signed blocklist is installed. Update signed definitions first.');
  if (expectedDomains) {
    if (!Array.isArray(expectedDomains)) throw new Error('Expected signed domains must be an array.');
    const expected = [...new Set(expectedDomains.map(value => String(value).trim().toLowerCase()))].sort();
    const actual = [...domains].sort();
    if (expected.length !== actual.length || expected.some((value, index) => value !== actual[index])) {
      throw new Error('Stored blocklist does not match the active signed definitions. Reapply the verified definitions before enabling the web shield.');
    }
  }
  const result = clean + '\n' + A + '\n' + domains.map(domain => '0.0.0.0 ' + domain).join('\n') + '\n' + B + '\n';
  await replaceFile(hosts, result);
  return domains.length;
}
async function writeBlocklist(inputDomains, listFile) {
  if (!Array.isArray(inputDomains) || inputDomains.length > 50000) throw new Error('Signed blocklist must be an array within the configured limit.');
  if (inputDomains.some(value => typeof value !== 'string' || !validDomain(value))) throw new Error('Signed blocklist contains an invalid domain.');
  const domains = [...new Set(inputDomains.map(value => value.trim().toLowerCase()))];
  if (domains.length !== inputDomains.length) throw new Error('Signed blocklist contains duplicate domains. Rebuild and re-sign the bundle.');
  if (domains.length > MAX_HOSTS_DOMAINS) throw new Error(`Signed blocklist exceeds the ${MAX_HOSTS_DOMAINS.toLocaleString()}-domain hosts-file limit. Split the feed or reduce its size before signing.`);
  await fsp.mkdir(path.dirname(listFile), { recursive: true });
  const temp = listFile + '.tmp-' + process.pid;
  try {
    await fsp.writeFile(temp, domains.join('\n') + (domains.length ? '\n' : ''), { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    await fsp.rename(temp, listFile);
  } catch (error) {
    await fsp.unlink(temp).catch(() => {});
    throw error;
  }
  return domains.length;
}

/* ---- firewall (netsh; needs administrator) ---- */
const POL = ['blockinbound,allowoutbound', 'blockinboundalways,allowoutbound', 'blockinboundalways,blockoutbound'];
async function firewallStatus() {
  if (!WIN) throw new Error('Windows Firewall status is available on Windows only.');
  const script = `
$ErrorActionPreference = 'Stop'
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, AllowInboundRules, NotifyOnListen, LogAllowed, LogBlocked, LogFileName, LogMaxSizeKilobytes)
if ($profiles.Count -eq 0) { throw 'Windows returned no active firewall profiles.' }
[pscustomobject]@{
  checkedAt = (Get-Date).ToString('o')
  profiles = @($profiles | ForEach-Object {
    [pscustomobject]@{
      name = [string]$_.Name
      enabled = [bool]$_.Enabled
      defaultInboundAction = [string]$_.DefaultInboundAction
      defaultOutboundAction = [string]$_.DefaultOutboundAction
      allowInboundRules = [string]$_.AllowInboundRules
      notifyOnListen = [bool]$_.NotifyOnListen
      logAllowed = [bool]$_.LogAllowed
      logBlocked = [bool]$_.LogBlocked
      logFileName = [string]$_.LogFileName
      logMaxSizeKilobytes = [int]$_.LogMaxSizeKilobytes
    }
  })
} | ConvertTo-Json -Compress -Depth 4
`;
  const result = await runPowerShell(script, 30000);
  if (!result.ok) throw new Error(result.err || 'Windows Firewall profiles could not be read.');
  const payload = parseJsonOutput(result.out);
  if (!payload || !Array.isArray(payload.profiles) || !payload.profiles.length) {
    throw new Error('Windows returned an invalid firewall profile report.');
  }
  const profiles = payload.profiles.map(profile => ({
    name: String(profile.name || 'Unknown'),
    enabled: profile.enabled === true || String(profile.enabled).toLowerCase() === 'true',
    defaultInboundAction: String(profile.defaultInboundAction || 'Unknown'),
    defaultOutboundAction: String(profile.defaultOutboundAction || 'Unknown'),
    allowInboundRules: String(profile.allowInboundRules || 'Unknown'),
    notifyOnListen: profile.notifyOnListen === true || String(profile.notifyOnListen).toLowerCase() === 'true',
    logAllowed: profile.logAllowed === true || String(profile.logAllowed).toLowerCase() === 'true',
    logBlocked: profile.logBlocked === true || String(profile.logBlocked).toLowerCase() === 'true',
    logFileName: String(profile.logFileName || ''),
    logMaxSizeKilobytes: Number(profile.logMaxSizeKilobytes || 0)
  }));
  return {
    checkedAt: payload.checkedAt ? new Date(payload.checkedAt).toISOString() : new Date().toISOString(),
    profiles,
    enabledProfiles: profiles.filter(profile => profile.enabled).length,
    allProfilesEnabled: profiles.every(profile => profile.enabled),
    management: 'Windows Defender Firewall via Windows Firewall APIs; Marsh provides policy controls and app rules, not a separate packet-filter driver.'
  };
}
async function firewallSetLogging(profile, logBlocked, logAllowed) {
  if (!WIN) throw new Error('Windows Firewall logging controls are available on Windows only.');
  const names = { Domain: 'Domain', Private: 'Private', Public: 'Public' };
  if (typeof profile !== 'string' || !Object.prototype.hasOwnProperty.call(names, profile)) {
    throw new Error('Choose a supported Windows Firewall profile.');
  }
  if (typeof logBlocked !== 'boolean' || typeof logAllowed !== 'boolean') {
    throw new Error('Firewall logging choices must be true or false.');
  }
  if (!(await isAdmin())) throw new Error('Administrator approval is required to change Windows Firewall logging.');
  const selected = names[profile];
  const blocked = logBlocked ? '$true' : '$false';
  const allowed = logAllowed ? '$true' : '$false';
  const script = `
$ErrorActionPreference = 'Stop'
$profileName = '${selected}'
Set-NetFirewallProfile -Profile $profileName -LogBlocked ${blocked} -LogAllowed ${allowed} -ErrorAction Stop
$effective = Get-NetFirewallProfile -PolicyStore ActiveStore -Name $profileName -ErrorAction Stop
$result = [pscustomobject]@{
  name = [string]$effective.Name
  enabled = [bool]$effective.Enabled
  logBlocked = [bool]$effective.LogBlocked
  logAllowed = [bool]$effective.LogAllowed
  logFileName = [string]$effective.LogFileName
  logMaxSizeKilobytes = [int]$effective.LogMaxSizeKilobytes
}
if ($result.logBlocked -ne ${blocked} -or $result.logAllowed -ne ${allowed}) {
  throw 'Windows did not confirm the requested firewall logging settings; policy may be managed by Group Policy.'
}
$result | ConvertTo-Json -Compress -Depth 3
`;
  const result = await runPowerShell(script, 30000);
  if (!result.ok) throw new Error(result.err || 'Windows Firewall logging settings could not be applied and verified.');
  const payload = parseJsonOutput(result.out);
  if (!payload || payload.name !== selected ||
      (payload.logBlocked === true || String(payload.logBlocked).toLowerCase() === 'true') !== logBlocked ||
      (payload.logAllowed === true || String(payload.logAllowed).toLowerCase() === 'true') !== logAllowed) {
    throw new Error('Windows returned an incomplete firewall logging status. Refresh firewall status before relying on the setting.');
  }
  return {
    name: selected,
    enabled: payload.enabled === true || String(payload.enabled).toLowerCase() === 'true',
    logBlocked,
    logAllowed,
    logFileName: String(payload.logFileName || ''),
    logMaxSizeKilobytes: Number(payload.logMaxSizeKilobytes || 0),
    verified: true
  };
}
async function netMode(i) {
  if (!WIN) throw new Error('Windows only');
  if (!Number.isInteger(i) || i < 0 || i >= POL.length) throw new Error('Bad mode');
  let r = await run('netsh', ['advfirewall', 'set', 'allprofiles', 'state', 'on']);
  if (!r.ok) throw new Error(r.err || 'Run MarshAntiVirus as administrator');
  r = await run('netsh', ['advfirewall', 'set', 'allprofiles', 'firewallpolicy', POL[i]]);
  if (!r.ok) throw new Error(r.err);
}
const ruleName = f => 'MarshAV_Block_' + crypto.createHash('sha1').update(f.toLowerCase()).digest('hex').slice(0, 10);
async function blockApp(file) {
  if (!WIN) throw new Error('Windows only');
  if (typeof file !== 'string' || !path.isAbsolute(file) || path.extname(file).toLowerCase() !== '.exe') throw new Error('Choose a valid .exe application.');
  const stat = await fsp.stat(file).catch(() => null);
  if (!stat || !stat.isFile()) throw new Error('The selected application no longer exists.');
  const n = ruleName(file);
  let added = false;
  for (const dir of ['out', 'in']) {
    const r = await run('netsh', ['advfirewall', 'firewall', 'add', 'rule', 'name=' + n, 'dir=' + dir, 'action=block', 'program=' + file, 'enable=yes']);
    if (!r.ok) {
      if (added) await run('netsh', ['advfirewall', 'firewall', 'delete', 'rule', 'name=' + n]);
      throw new Error(r.err || 'Run MarshAntiVirus as administrator');
    }
    added = true;
  }
  return { name: n, file };
}
async function unblockApp(name) {
  if (!/^MarshAV_Block_[a-f0-9]{10}$/.test(name)) throw new Error('Bad rule');
  const result = await run('netsh', ['advfirewall', 'firewall', 'delete', 'rule', 'name=' + name]);
  if (!result.ok) throw new Error(result.err || 'Could not remove the firewall rule.');
}
async function isAdmin() { if (!WIN) return process.getuid ? process.getuid() === 0 : false; return (await run('net', ['session'])).ok; }


/* ---- Windows VPN profile integration (uses profiles configured in Windows) ---- */
function validateVpnProfileName(value) {
  if (typeof value !== 'string') throw new Error('VPN profile name must be text.');
  const name = value.trim();
  if (!name || name.length > 256 || /[\u0000-\u001f\u007f]/.test(name)) throw new Error('Invalid Windows VPN profile name.');
  return name;
}
function normalizeVpnProfiles(value) {
  const rows = Array.isArray(value) ? value : value ? [value] : [];
  const seen = new Set();
  return rows.map(row => ({
    name: String(row && row.Name || '').slice(0, 256),
    server: String(row && row.ServerAddress || '').slice(0, 500),
    status: String(row && row.ConnectionStatus || 'Unknown').slice(0, 40),
    scope: String(row && row.Scope || 'User').slice(0, 20),
    tunnelType: String(row && row.TunnelType || '').slice(0, 40),
    splitTunneling: row && row.SplitTunneling === true
  })).filter(row => {
    if (!row.name || /[\u0000-\u001f\u007f]/.test(row.name)) return false;
    const key = row.scope + '\\' + row.name.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key); return true;
  }).slice(0, 100);
}
async function vpnProfiles() {
  if (!WIN) throw new Error('Windows VPN profile integration is available on Windows only.');
  const script = `
$ErrorActionPreference = 'Continue'
$rows = New-Object System.Collections.Generic.List[object]
try { Get-VpnConnection -ErrorAction Stop | ForEach-Object { $rows.Add([pscustomobject]@{ Name=$_.Name; ServerAddress=$_.ServerAddress; ConnectionStatus=[string]$_.ConnectionStatus; Scope='User'; TunnelType=[string]$_.TunnelType; SplitTunneling=[bool]$_.SplitTunneling }) } } catch {}
try { Get-VpnConnection -AllUserConnection -ErrorAction Stop | ForEach-Object { $rows.Add([pscustomobject]@{ Name=$_.Name; ServerAddress=$_.ServerAddress; ConnectionStatus=[string]$_.ConnectionStatus; Scope='All users'; TunnelType=[string]$_.TunnelType; SplitTunneling=[bool]$_.SplitTunneling }) } } catch {}
ConvertTo-Json -InputObject @($rows.ToArray()) -Compress -Depth 3
`;
  const result = await runPowerShell(script, 30000);
  if (!result.ok) throw new Error(result.err || 'Could not list configured Windows VPN profiles.');
  return normalizeVpnProfiles(parseJsonOutput(result.out, []));
}
function vpnConnect(name) {
  if (!WIN) return Promise.reject(new Error('Windows VPN profile integration is available on Windows only.'));
  const profile = validateVpnProfileName(name);
  const exe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'rasphone.exe');
  return new Promise((resolve, reject) => {
    let child;
    try { child = spawn(exe, ['-d', profile], { detached: true, stdio: 'ignore', windowsHide: false }); }
    catch (error) { reject(new Error(error.message || 'Could not open the Windows VPN dialer.')); return; }
    child.once('error', error => reject(new Error(error.message || 'Could not open the Windows VPN dialer.')));
    child.once('spawn', () => { child.unref(); resolve({ accepted: true, profile, message: 'Windows VPN dialer opened. Authentication is handled by Windows.' }); });
  });
}
async function vpnDisconnect(name) {
  if (!WIN) throw new Error('Windows VPN profile integration is available on Windows only.');
  const profile = validateVpnProfileName(name);
  const exe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'rasdial.exe');
  const result = await run(exe, [profile, '/disconnect']);
  if (!result.ok) throw new Error(result.err || 'Windows could not disconnect this VPN profile. It may already be disconnected.');
  return { disconnected: true, profile };
}

/* ---- Windows camera/microphone privacy audit ---- */
function normalizePrivacyRows(value) {
  const rows = Array.isArray(value) ? value : value ? [value] : [];
  return rows.filter(row => row && ['webcam', 'microphone'].includes(String(row.Capability || '').toLowerCase()))
    .map(row => ({
      capability: String(row.Capability).toLowerCase(),
      app: String(row.App || 'Unknown app').slice(0, 500),
      scope: String(row.Scope || 'Current user').slice(0, 30),
      permission: ['allow', 'deny'].includes(String(row.Permission || '').toLowerCase()) ? String(row.Permission).toLowerCase() : 'not recorded',
      lastUsedStart: row.LastUsedStart ? String(row.LastUsedStart).slice(0, 40) : null,
      lastUsedStop: row.LastUsedStop ? String(row.LastUsedStop).slice(0, 40) : null
    })).slice(0, 500);
}
async function privacyAudit() {
  if (!WIN) throw new Error('Camera and microphone privacy audit is available on Windows only.');
  const script = `
$ErrorActionPreference = 'SilentlyContinue'
$rows = New-Object System.Collections.Generic.List[object]
function Convert-AccessTime($value) { try { $n=[int64]$value; if ($n -gt 0) { return [DateTime]::FromFileTimeUtc($n).ToString('o') } } catch {}; return $null }
foreach ($cap in @('webcam','microphone')) {
  $root = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\' + $cap
  if (-not (Test-Path -LiteralPath $root)) { continue }
  $keys = @()
  try { $keys += Get-Item -LiteralPath $root -ErrorAction Stop } catch {}
  try { $children = @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Select-Object -First 250); $keys += $children } catch { $children = @() }
  foreach ($child in $children) {
    if ($child.PSChildName -eq 'NonPackaged') { try { $keys += @(Get-ChildItem -LiteralPath $child.PSPath -ErrorAction Stop | Select-Object -First 250) } catch {} }
  }
  foreach ($key in $keys) {
    try {
      $p = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
      $app = [string]$key.PSChildName
      if ($key.PSPath -eq $root) { $app = 'Default permission' }
      $rows.Add([pscustomobject]@{ Capability=$cap; App=$app; Scope='Current user'; Permission=[string]$p.Value; LastUsedStart=(Convert-AccessTime $p.LastUsedTimeStart); LastUsedStop=(Convert-AccessTime $p.LastUsedTimeStop) })
    } catch {}
  }
}
ConvertTo-Json -InputObject @($rows.ToArray()) -Compress -Depth 3
`;
  const result = await runPowerShell(script, 30000);
  if (!result.ok) throw new Error(result.err || 'Could not read Windows camera/microphone privacy settings.');
  return normalizePrivacyRows(parseJsonOutput(result.out, []));
}

module.exports = { junkDirs, junk, shred, startupList, startupSet, pwned, defenderStatus, defenderUpdate, defenderScan, defenderHistory, enableDefenderProtection, runningProcesses, webSet, writeBlocklist, readDomains, netMode, firewallStatus, firewallSetLogging, blockApp, unblockApp, isAdmin, HOSTS, validDomain, MAX_HOSTS_DOMAINS, validateVpnProfileName, normalizeVpnProfiles, vpnProfiles, vpnConnect, vpnDisconnect, normalizePrivacyRows, privacyAudit, securityPosture, driverAudit };
