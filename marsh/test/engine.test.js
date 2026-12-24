'use strict';
// Local defensive-engine regression tests. These do not certify antivirus effectiveness.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const scanner = require('../engine/scanner');
const quarantine = require('../engine/quarantine');
const tools = require('../engine/tools');
const vault = require('../engine/vault');
const defs = require('../engine/defs');
const SecretStore = require('../engine/secretStore');
const SafeStorageAdapters = require('../engine/electronSafeStorage');
const store = require('../engine/store');
const realtime = require('../engine/realtime');
const PE = require('../engine/pe');
const Archives = require('../engine/archives');
const ProcessSignals = require('../engine/processSignals');
const NativeService = require('../engine/nativeServiceClient');
const PlatformSecurity = require('../engine/platformSecurity');
const DriverAudit = require('../engine/driverAudit');
const PlistCompat = require('../tools/patch-plist-esm.cjs');
const { EventEmitter } = require('events');
const { execFileSync } = require('child_process');
const MarshRules = require('../browser-extension/rules');
const zlib = require('zlib');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'marsh-test-'));
const clearTestCanaryHiddenAttribute = file => {
  if (process.platform === 'win32') execFileSync('attrib.exe', ['-h', file], { windowsHide: true, stdio: 'ignore' });
};
const write = (name, data) => { const file = path.join(tmp, name); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, data); return file; };
const fakePE = size => Buffer.concat([Buffer.from('MZ'), crypto.randomBytes(size)]);
function validPEFixture() {
  const b = Buffer.alloc(0x400, 0);
  b.write('MZ', 0, 'ascii'); b.writeUInt32LE(0x80, 0x3c); b.write('PE\0\0', 0x80, 'binary');
  const c = 0x84; b.writeUInt16LE(0x8664, c); b.writeUInt16LE(1, c + 2); b.writeUInt16LE(0xf0, c + 16); b.writeUInt16LE(0x0022, c + 18);
  const o = c + 20; b.writeUInt16LE(0x20b, o); b.writeUInt32LE(0x1000, o + 16); b.writeUInt16LE(0x8160, o + 70);
  const sh = o + 0xf0; b.write('.text', sh, 'ascii'); b.writeUInt32LE(0x200, sh + 8); b.writeUInt32LE(0x1000, sh + 12); b.writeUInt32LE(0x200, sh + 16); b.writeUInt32LE(0x200, sh + 20); b.writeUInt32LE(0x60000020, sh + 36);
  return b;
}
function zipFixture(entries) {
  const locals = [], centrals = []; let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8'); const raw = Buffer.from(entry.contents); const packed = zlib.deflateRawSync(raw); const crc = Archives.crc32(raw);
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6); local.writeUInt16LE(8, 8); local.writeUInt32LE(crc, 14); local.writeUInt32LE(packed.length, 18); local.writeUInt32LE(raw.length, 22); local.writeUInt16LE(name.length, 26);
    locals.push(local, name, packed);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(0x0800, 8); central.writeUInt16LE(8, 10); central.writeUInt32LE(crc, 16); central.writeUInt32LE(packed.length, 20); central.writeUInt32LE(raw.length, 24); central.writeUInt16LE(name.length, 28); central.writeUInt32LE(0x81a40000, 38); central.writeUInt32LE(offset, 42);
    centrals.push(central, name); offset += local.length + name.length + packed.length;
  }
  const directory = Buffer.concat(centrals); const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10); eocd.writeUInt32LE(directory.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, eocd]);
}
let passed = 0;
const ok = (condition, message) => { assert(condition, message); passed++; console.log('  ok  ' + message); };

(async () => {
  const postureEnabled = PlatformSecurity.normalize({
    osCaption: 'Microsoft Windows 11 Pro',
    osVersion: '10.0.26100',
    osBuild: '26100',
    secureBoot: true,
    tpmPresent: true,
    tpmReady: true,
    vbsStatus: 2,
    securityServicesConfigured: [1, 2, 3, 4, 5, 7],
    securityServicesRunning: [1, 2, 3, 4, 5, 7],
    vulnerableDriverBlocklist: null,
    controlledFolderAccess: 1,
    defender: {
      serviceEnabled: true,
      antivirusEnabled: true,
      realTimeProtectionEnabled: true,
      behaviorMonitoringEnabled: true,
      tamperProtected: true,
      networkProtection: 1,
      puaProtection: 1,
      cloudProtectionLevel: 2,
      asrRules: [
        { id: '26190899-1602-49e8-8b27-eb1d0a1ce869', action: 1 },
        { id: 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', action: 2 },
        { id: '3b576869-a4ec-4529-8536-b80a7769e899', action: 6 }
      ]
    }
  });
  ok(postureEnabled.secureBoot === 'enabled' && postureEnabled.tpm.present === 'enabled' && postureEnabled.tpm.ready === 'enabled',
    'Platform posture correctly reports Secure Boot and TPM evidence');
  ok(postureEnabled.vbs === 'running' && postureEnabled.hvci === 'running' &&
    postureEnabled.credentialGuard === 'running' && postureEnabled.kernelStackProtection === 'running',
    'Platform posture distinguishes running VBS, Credential Guard, HVCI and kernel stack protection');
  ok(postureEnabled.secureLaunch === 'running' && postureEnabled.smmFirmwareMeasurement === 'running' &&
    postureEnabled.hypervisorEnforcedPagingTranslation === 'running',
    'Platform posture reports additional Windows virtualization-backed security services');
  ok(postureEnabled.vulnerableDriverBlocklist === 'unknown' && postureEnabled.controlledFolderAccess === 'enabled',
    'Platform posture does not infer driver-blocklist policy from HVCI and reports Controlled Folder Access separately');
  ok(postureEnabled.defender.realtime === 'enabled' && postureEnabled.defender.behaviorMonitoring === 'enabled' &&
    postureEnabled.defender.tamperProtection === 'enabled',
    'Platform posture reports Defender real-time, behavior monitoring and Tamper Protection states');
  ok(postureEnabled.defender.networkProtection === 'enabled' && postureEnabled.defender.puaProtection === 'enabled' &&
    postureEnabled.defender.cloudProtection === 'advanced',
    'Platform posture reports Defender Network Protection, PUA and cloud protection settings');
  ok(postureEnabled.defender.asr.state === 'reported' && postureEnabled.defender.asr.counts.block === 1 &&
    postureEnabled.defender.asr.counts.audit === 1 && postureEnabled.defender.asr.counts.warn === 1,
    'Platform posture summarizes Defender Attack Surface Reduction rules by enforcement mode');
  ok(postureEnabled.marsh.minifilter === 'not-included-in-this-build' && postureEnabled.marsh.elam === 'not-installed' && postureEnabled.marsh.ppl === 'not-registered',
    'Platform posture never claims that Marsh kernel, ELAM or PPL components are installed');
  const postureUnknown = PlatformSecurity.normalize({});
  ok(postureUnknown.secureBoot === 'unknown' && postureUnknown.vbs === 'unknown' &&
    postureUnknown.hvci === 'unknown' && postureUnknown.controlledFolderAccess === 'unknown' &&
    postureUnknown.defender.networkProtection === 'unknown' && postureUnknown.defender.asr.state === 'unknown',
    'Missing Windows security evidence remains unknown instead of being misreported as disabled or enabled');
  const postureConfiguredNotRunning = PlatformSecurity.normalize({
    securityServicesConfigured: [1, 2, 5, 6],
    securityServicesRunning: []
  });
  ok(postureConfiguredNotRunning.credentialGuard === 'configured-not-running' &&
    postureConfiguredNotRunning.hvci === 'configured-not-running' &&
    postureConfiguredNotRunning.kernelStackProtection === 'audit-configured-not-running',
    'Platform posture distinguishes configured but inactive security services from running protections');
  const postureDisabled = PlatformSecurity.normalize({
    secureBoot: false, tpmPresent: false, vbsStatus: 0, securityServicesConfigured: [], securityServicesRunning: [],
    vulnerableDriverBlocklist: 0, controlledFolderAccess: 0,
    defender: { networkProtection: 0, puaProtection: 0, cloudProtectionLevel: 0, asrRules: [] }
  });
  ok(postureDisabled.secureBoot === 'disabled' && postureDisabled.tpm.present === 'disabled' &&
    postureDisabled.hvci === 'not-configured' && postureDisabled.vulnerableDriverBlocklist === 'disabled' &&
    postureDisabled.controlledFolderAccess === 'disabled' && postureDisabled.defender.networkProtection === 'disabled',
    'Platform posture distinguishes explicitly disabled protections from unavailable evidence');

  const plistImportSource = [
    'import plist from "plist";',
    "import plist_1 from 'plist';",
    'import { parse } from "plist";'
  ].join('\n');
  const plistPatchedSource = PlistCompat.replaceDefaultPlistImports(plistImportSource);
  ok(plistPatchedSource.includes('import * as plist from "plist";') &&
    plistPatchedSource.includes("import * as plist_1 from 'plist';") &&
    plistPatchedSource.includes('import { parse } from "plist";'),
    'Plist ESM import compatibility patch rewrites only default imports');
  const driverInventory = DriverAudit.normalizeInventory([
    {
      name: 'ExampleDriver',
      displayName: 'Example Genuine Device Driver',
      path: 'C:\\Windows\\System32\\drivers\\example.sys',
      state: 'Running',
      startMode: 'Boot',
      provider: 'Example Hardware Ltd.',
      signer: 'Example Hardware Ltd.',
      version: '1.2.3.4',
      pnpReportedSigned: true
    },
    {
      name: 'ExampleDriverDuplicate',
      displayName: 'Duplicate inventory record',
      path: 'C:\\Windows\\System32\\drivers\\EXAMPLE.sys',
      state: 'Stopped'
    },
    {
      name: 'RemoteDriver',
      path: '\\\\server\\share\\evil.sys',
      state: 'Running'
    }
  ]);
  ok(driverInventory.items.length === 2 &&
    driverInventory.items[0].path === 'C:\\Windows\\System32\\drivers\\example.sys' &&
    driverInventory.items[0].pnpReportedSigned === true &&
    driverInventory.items[1].path === '',
    'Driver inventory deduplicates local paths and retains unresolvable entries as not-assessed records');
  ok(DriverAudit.windowsDriverPath('\\\\server\\share\\remote.sys') === '' &&
    DriverAudit.windowsDriverPath('relative\\driver.sys') === '',
    'Driver inspection rejects UNC and relative paths instead of following them');
  const ambiguousDriverInventory = DriverAudit.normalizeInventory([{
    name: 'SharedNameDriver',
    path: 'C:\\Windows\\System32\\drivers\\shared.sys',
    providers: ['Vendor One', 'Vendor Two'],
    signers: ['Signer One', 'Signer Two']
  }]);
  ok(ambiguousDriverInventory.items[0].metadataAmbiguous === true &&
    ambiguousDriverInventory.items[0].providers.length === 2 &&
    ambiguousDriverInventory.items[0].signers.length === 2,
    'Conflicting Plug-and-Play provenance is preserved as ambiguous, never resolved by filename guesswork');
  const genuineDriverAssessment = DriverAudit.assess(driverInventory.items[0], {
    sha256: 'a'.repeat(64), hashSkipped: false, size: 16384, pe: { valid: true },
    score: 0,
    reasons: [],
    signatureMatch: false,
    authenticode: { status: 'Valid', subject: 'CN=Example Hardware Ltd.', verificationMethod: 'catalog-aware' }
  });
  ok(genuineDriverAssessment.classification === 'no-known-indicators' &&
    genuineDriverAssessment.blocked === false && genuineDriverAssessment.quarantined === false &&
    genuineDriverAssessment.stopped === false,
    'A validly signed genuine-driver fixture is inspected and never blocked or quarantined');
  const unsignedDriverAssessment = DriverAudit.assess(driverInventory.items[0], {
    sha256: 'b'.repeat(64), hashSkipped: false, size: 16384, pe: { valid: true }, score: 0, reasons: [], signatureMatch: false,
    authenticode: { status: 'NotSigned', subject: '' }
  });
  ok(unsignedDriverAssessment.classification === 'signature-review' &&
    unsignedDriverAssessment.blocked === false && unsignedDriverAssessment.quarantined === false,
    'An unsigned driver is marked for review but is not treated as malware or blocked');
  const signedHeuristicAssessment = DriverAudit.assess(driverInventory.items[0], {
    sha256: 'c'.repeat(64), hashSkipped: false, size: 16384, pe: { valid: true }, score: 45, reasons: ['Synthetic benign PE heuristic fixture'],
    signatureMatch: false,
    authenticode: { status: 'Valid', subject: 'CN=Example Hardware Ltd.' }
  });
  ok(signedHeuristicAssessment.classification === 'heuristic-review' &&
    signedHeuristicAssessment.blocked === false && signedHeuristicAssessment.quarantined === false,
    'A signed driver is still inspected for content indicators without automatic enforcement');
  const exactDriverMatch = DriverAudit.assess(driverInventory.items[0], {
    sha256: 'd'.repeat(64), hashSkipped: false, size: 16384, pe: { valid: true }, score: 100, reasons: ['Exact synthetic test hash'],
    signatureMatch: true,
    authenticode: { status: 'Valid', subject: 'CN=Example Hardware Ltd.' }
  });
  ok(exactDriverMatch.classification === 'known-malware-hash-match' &&
    exactDriverMatch.blocked === false && exactDriverMatch.quarantined === false &&
    exactDriverMatch.stopped === false,
    'An exact driver hash match raises an urgent alert without changing the installed driver');
  const incompleteDriverAssessment = DriverAudit.assess(driverInventory.items[0], {
    sha256: null, hashSkipped: true, score: 0, reasons: [],
    authenticode: { status: 'Valid', subject: 'CN=Example Hardware Ltd.' },
    pe: { valid: true }
  });
  ok(incompleteDriverAssessment.classification === 'incomplete-inspection' &&
    incompleteDriverAssessment.hashComplete === false && incompleteDriverAssessment.blocked === false,
    'Drivers exceeding local hash limits are explicitly marked incomplete, never clean or blocked');
  const lowConfidenceDriver = DriverAudit.assess(driverInventory.items[0], {
    sha256: 'e'.repeat(64), hashSkipped: false, score: 20,
    reasons: ['Single low-confidence metadata indicator'],
    authenticode: { status: 'Valid' }, pe: { valid: true }
  });
  ok(lowConfidenceDriver.classification === 'low-confidence-indicators' &&
    lowConfidenceDriver.blocked === false && lowConfidenceDriver.quarantined === false,
    'Low-confidence driver indicators remain informational and do not affect device drivers');
  const driverSummary = DriverAudit.summarize([
    genuineDriverAssessment, unsignedDriverAssessment, signedHeuristicAssessment, exactDriverMatch
  ], 4, false);
  ok(driverSummary.counts.inspected === 4 && driverSummary.counts.knownMalwareHashMatches === 1 &&
    driverSummary.counts.signatureReviews === 1 && driverSummary.counts.heuristicReviews === 1,
    'Driver audit summary separates detections from signature and heuristic review states');

  // Native service protocol tests use a deterministic fake pipe; live Windows integration is covered by test-native-service.ps1.
  const nativeFile = write('native-service/signed-test.exe', 'test bytes');
  const encodedNativePath = NativeService.encodeFilePath(nativeFile);
  ok(Buffer.from(encodedNativePath, 'base64').toString('utf8') === path.resolve(nativeFile), 'Native service path encoding uses absolute UTF-8 paths');
  assert.throws(() => NativeService.encodeFilePath('relative.exe'), /absolute file path/);
  ok(true, 'Native service client rejects relative file paths');
  function fakeExec(response) {
    return (_exe, args, _options, callback) => {
      process.nextTick(() => callback(null, response, ''));
      return { pid: 1234, args };
    };
  }
  const nativeStatusClient = NativeService.createNativeServiceClient({ platform: 'win32', clientPath: 'MarshProtectionClient.exe', execFileImpl: fakeExec('{"ok":true,"service":"MarshProtectionService","version":"0.5.11","state":"running","capabilities":["named-pipe","winverifytrust-authenticode","read-only-ipc"]}') });
  const nativeStatus = await nativeStatusClient.status();
  ok(nativeStatus.available && nativeStatus.running && nativeStatus.version === '0.5.11', 'Native service client parses and validates the SCM-authenticated service handshake');
  const nativeVerifyClient = NativeService.createNativeServiceClient({ platform: 'win32', clientPath: 'MarshProtectionClient.exe', execFileImpl: fakeExec('{"ok":true,"status":"Valid","thumbprint":"ab cd 12","subject":"Marsh Test Publisher","trustStatus":0,"method":"WinVerifyTrust","revocationPolicy":"cached-chain-excluding-root"}') });
  const nativeVerification = await nativeVerifyClient.verifyAuthenticode(nativeFile);
  ok(nativeVerification.available && nativeVerification.status === 'Valid' && nativeVerification.thumbprint === 'ABCD12' && nativeVerification.verificationMethod === 'WinVerifyTrust', 'Native Authenticode response is normalized without treating a valid signature as a publisher allowlist match');
  const noServiceClient = NativeService.createNativeServiceClient({ platform: 'win32', clientPath: 'MarshProtectionClient.exe', execFileImpl: (_exe, _args, _options, callback) => { process.nextTick(() => callback(new Error('Native service pipe is not available.'), '', '')); } });
  ok(!(await noServiceClient.status()).running, 'Unavailable native service is reported honestly instead of as active protection');
  const unsupportedClient = NativeService.createNativeServiceClient({ platform: 'linux' });
  ok(!(await unsupportedClient.status()).available, 'Native service reports unsupported platforms without attempting a Windows pipe connection');

  const defsDir = path.join(tmp, 'defs');
  const signingPair = crypto.generateKeyPairSync('ed25519');
  const publicPem = signingPair.publicKey.export({ type: 'spki', format: 'pem' });
  const privateKey = signingPair.privateKey;
  defs.init(defsDir, { publicKeyPem: publicPem });
  const ownScanner = path.join(__dirname, '..', 'engine', 'scanner.js');
  ok(scanner.isAppPath(ownScanner), 'Application source paths are recognized precisely');
  ok(await scanner.inspect(ownScanner) === null, 'The scanner never reports or quarantines its own source file');
  const externalScanner = write('external-tools/scanner.js', "eval(atob('YQ=='));\n");
  ok(!scanner.isAppPath(externalScanner) && !!(await scanner.inspect(externalScanner)), 'A similarly named script outside the app tree is still inspected');
  const eicar = write('samples/eicar.com.txt', scanner.EICAR);
  const disguised = write('samples/holiday.jpg', fakePE(3000));
  const doubleExtension = write('samples/invoice.pdf.exe', fakePE(500));
  const script = write('samples/run.ps1', 'powershell -nop -w hidden -enc ' + 'QQBBAEEAQQBBAEEAQQBBAEEAQQBBAEEAQQBBAEEAQQBBAEEAQQBBAEEA'.repeat(2));
  const cleanText = write('samples/notes.txt', 'shopping list: milk, eggs');
  const cleanScript = write('samples/hello.ps1', 'Write-Host "hello"');
  const cleanExe = write('samples/tool.exe', fakePE(800).fill(0x41, 100));
  const jsPayload = write('samples/suspicious.js', 'const payload = atob(\"Y29kZQ==\"); eval(atob(\"Y29kZQ==\"));');
  const benignAutorun = write('samples/driver-media/autorun.inf', '[autorun]\nopen=setup.exe\n');
  const benignHookDll = write('samples/Downloads/IntelWiDiUtil.dll', Buffer.concat([Buffer.from('MZ'), Buffer.from('SetWindowsHookEx GetAsyncKeyState VirtualAllocEx WriteProcessMemory CreateRemoteThread')]));
  const known = write('samples/renamed-file.data', fakePE(200));
  const knownHash = crypto.createHash('sha256').update(fs.readFileSync(known)).digest('hex');
  defs.add(knownHash);

  const result = await scanner.scan({ roots: [path.join(tmp, 'samples')] });
  const finding = file => result.threats.find(item => item.file === file);
  ok(finding(eicar) && finding(eicar).testSample && finding(eicar).verdict === 'test-sample', 'EICAR is identified as a harmless test sample');
  ok(finding(disguised) && finding(disguised).score >= 55 && !finding(disguised).signatureMatch, 'Executable content with a media extension is flagged as suspicious');
  ok(finding(doubleExtension) && finding(doubleExtension).score >= 60, 'Misleading double extension is flagged');
  ok(finding(script) && finding(script).score >= 40, 'Encoded PowerShell pattern is flagged');
  const originalFetchForMb = global.fetch;
  let mbLookupCalls = 0;
  global.fetch = async (url, options = {}) => {
    mbLookupCalls++;
    assert.equal(String(url), 'https://mb-api.abuse.ch/api/v1/');
    assert.equal(new Headers(options.headers).get('Auth-Key'), 'test-key');
    return new Response(JSON.stringify({ query_status: 'hash_not_found' }), {
      status: 200, headers: { 'Content-Type': 'application/json' }
    });
  };
  try {
    await scanner.inspect(script, { mbKey: 'test-key' });
    ok(mbLookupCalls === 0, 'Ordinary file inspection never sends automatic MalwareBazaar queries');
    await scanner.inspect(script, { mbKey: 'test-key', mbLookup: true });
    ok(mbLookupCalls === 1, 'MalwareBazaar lookup runs only when explicitly requested by its caller');
  } finally {
    global.fetch = originalFetchForMb;
  }
  ok(finding(known) && finding(known).signatureMatch && finding(known).sha256 === knownHash, 'Known SHA-256 hash is matched even after file renaming');
  ok(!finding(cleanText) && !finding(cleanScript) && !finding(cleanExe), 'Ordinary text, script and executable samples are not flagged');
  ok(finding(jsPayload) && finding(jsPayload).verdict === 'suspicious', 'JavaScript decoded-content execution pattern is detected');
  ok(!finding(benignAutorun), 'A driver-media autorun installer entry is not treated as malware by itself');
  ok(!finding(benignHookDll), 'Low-confidence injection and keyboard-hook API strings alone do not flag a downloaded DLL');
  ok(!(await scanner.inspect(path.join(__dirname, '../engine/scanner.js'))), 'The scanner does not flag its own JavaScript source as a threat');
  ok(scanner.shouldAutoQuarantine({ signatureMatch: true, testSample: false, sha256: 'a'.repeat(64) }) &&
    !scanner.shouldAutoQuarantine({ signatureMatch: false, testSample: false, sha256: 'b'.repeat(64), score: 100 }) &&
    !scanner.shouldAutoQuarantine({ signatureMatch: true, testSample: true, sha256: 'c'.repeat(64) }),
    'Only exact definition matches—not heuristics, reputation warnings or EICAR—can auto-quarantine');
  const junctionTargetDir = path.join(tmp, 'junction-target');
  const junctionRoot = path.join(tmp, 'junction-scan-root');
  fs.mkdirSync(junctionTargetDir); fs.mkdirSync(junctionRoot);
  const junctionTargetFile = path.join(junctionTargetDir, 'known-copy.bin');
  fs.copyFileSync(known, junctionTargetFile);
  const junctionPath = path.join(junctionRoot, 'linked-target');
  fs.symlinkSync(junctionTargetDir, junctionPath, process.platform === 'win32' ? 'junction' : 'dir');
  const junctionScan = await scanner.scan({ roots: [junctionRoot] });
  ok(!junctionScan.threats.some(item => path.resolve(item.file).toLowerCase() === path.resolve(junctionTargetFile).toLowerCase()),
    'Full directory scans do not traverse symbolic links or Windows junctions');
  const hashLimitFile = write('samples/hash-limit.txt', 'This harmless file is intentionally larger than the test hash limit.');
  const hashLimitScan = await scanner.scan({ roots: [hashLimitFile], maxHashBytes: 1 });
  ok(hashLimitScan.scanned === 1 && hashLimitScan.incomplete === 1 &&
    hashLimitScan.threats.length === 0 && hashLimitScan.incompleteFiles[0]?.file === hashLimitFile,
    'Files over the configured hash limit are reported as incomplete, never silently counted as clean');
  const hashDisabledAssessment = await scanner.inspect(hashLimitFile, { hash: false });
  ok(hashDisabledAssessment?.hashSkipped === true && hashDisabledAssessment.verdict === 'incomplete' &&
    /SHA-256 scanning was disabled/.test(hashDisabledAssessment.hashSkipReason),
    'Disabling hashing produces an explicit incomplete result rather than a clean verdict');
  const unsupportedArchive = write('samples/unsupported-archive.zip', Buffer.from('This is not a valid ZIP archive, but is named as one.'));
  const unsupportedArchiveScan = await scanner.scan({ roots: [unsupportedArchive] });
  ok(unsupportedArchiveScan.scanned === 1 && unsupportedArchiveScan.archiveEntriesSkipped > 0 &&
    unsupportedArchiveScan.threats.length === 0,
    'Unsupported archive contents are counted as skipped rather than silently treated as inspected');
  const hashLimitAssessment = await scanner.inspect(hashLimitFile, { maxHashBytes: 1 });
  ok(hashLimitAssessment?.hashSkipped === true && hashLimitAssessment.verdict === 'incomplete' &&
    /exceeds the configured SHA-256 scan limit/.test(hashLimitAssessment.hashSkipReason),
    'Individual inspections expose an explicit incomplete verdict and reason when hashing is skipped');
  ok(result.scanned >= 10, 'Scanner processes the requested files');
  ok(!(await scanner.inspect(disguised, { heur: false })), 'Heuristic checks can be disabled independently');

  const feedHash1 = 'a'.repeat(64), feedHash2 = 'b'.repeat(64);
  const archivePayload = Buffer.from('known-malware-fixture-inside-nested-zip');
  const archivePayloadHash = crypto.createHash('sha256').update(archivePayload).digest('hex');
  const cleanAllow = write('samples/allowlisted-vendor.txt', 'curated trusted sample');
  const cleanAllowHash = crypto.createHash('sha256').update(fs.readFileSync(cleanAllow)).digest('hex');
  const pinnedPublisher = 'A'.repeat(40);
  const makeBundle = (sequence, opts = {}) => {
    const payload = defs.canonicalPayload({
      format: defs.FORMAT, keyId: defs.keyIdFor(signingPair.publicKey), sequence,
      issuedAt: opts.issuedAt ?? Date.now(), expiresAt: opts.expiresAt ?? Date.now() + 7 * 86400000,
      hashes: opts.hashes ?? [knownHash, feedHash1, feedHash2, archivePayloadHash],
      allowlistHashes: opts.allowlistHashes ?? [cleanAllowHash],
      trustedPublisherThumbprints: opts.publishers ?? [pinnedPublisher],
      blockedDomains: opts.domains ?? ['malware.example', 'phishing.test']
    });
    return { ...payload, signature: crypto.sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString('base64') };
  };
  const firstBundle = makeBundle(1);
  await defs.applySignedBundle(firstBundle);
  ok(defs.has(feedHash1) && defs.has(feedHash2) && defs.has(knownHash), 'Ed25519-signed bundle loads curated malware SHA-256 definitions');
  ok(defs.isAllowlistedHash(cleanAllowHash) && defs.isTrustedPublisher(pinnedPublisher), 'Signed allowlist hashes and trusted publisher thumbprints are loaded');
  ok(defs.blockedDomains().includes('malware.example'), 'Signed bundle loads browser and hosts-file block domains');
  ok(defs.canonicalPayload({ keyId: defs.keyIdFor(publicPem), sequence: 1, issuedAt: 1, expiresAt: 2, blockedDomains: ['Example.COM.'] }).blockedDomains[0] === 'example.com', 'Signed definition canonicalization matches browser normalization for trailing-dot domains');
  const tampered = { ...firstBundle, hashes: [...firstBundle.hashes, 'c'.repeat(64)] };
  await assert.rejects(() => defs.applySignedBundle(tampered), /signature verification failed/);
  ok(!defs.has('c'.repeat(64)), 'Tampered signed definition content is rejected without changing active definitions');
  await assert.rejects(() => defs.updateSignedBundle('https://feed.example/unsigned.txt', async () => `${feedHash1}\n${feedHash2}\n`), /valid JSON/);
  ok(defs.has(feedHash1), 'Unsigned HTTPS hash feeds cannot replace trusted definitions');
  const expired = makeBundle(2, { issuedAt: Date.now() - 10 * 86400000, expiresAt: Date.now() - 86400000 });
  await assert.rejects(() => defs.applySignedBundle(expired), /expired/);
  const allowlistedDriverImage = write('samples/vendor-driver.sys', validPEFixture());
  const allowlistedDriverHash = crypto.createHash('sha256').update(fs.readFileSync(allowlistedDriverImage)).digest('hex');
  const secondBundle = makeBundle(2, { allowlistHashes: [cleanAllowHash, allowlistedDriverHash] });
  const update = await defs.updateSignedBundle('https://feed.example/signed.json', async () => JSON.stringify(secondBundle));
  ok(update.sequence === 2 && defs.has(archivePayloadHash), 'A newer signed HTTPS bundle is accepted and activated atomically');
  ok(defs.isAllowlistedHash(allowlistedDriverHash), 'Synthetic vendor driver hash is included in the signed clean-driver allowlist');
  ok(await scanner.inspect(allowlistedDriverImage) === null,
    'Ordinary scanning respects an exact signed clean-driver hash allowlist');
  const deepAllowlistedDriver = await scanner.inspect(allowlistedDriverImage, {
    deepAudit: true, returnAssessment: true
  });
  ok(deepAllowlistedDriver && deepAllowlistedDriver.sha256 === allowlistedDriverHash &&
    deepAllowlistedDriver.pe?.valid === true && deepAllowlistedDriver.hashSkipped === false,
    'Deep driver audit still hashes and parses a publisher-allowlisted driver image');
  await assert.rejects(() => defs.applySignedBundle(firstBundle), /not newer/);
  ok(defs.getStatus().sequence === 2, 'Older signed bundles are rejected to prevent ordinary rollback');
  const staleDir = path.join(tmp, 'stale-install'); fs.mkdirSync(staleDir);
  fs.writeFileSync(path.join(staleDir, 'signed-bundle.json'), JSON.stringify(firstBundle));
  fs.writeFileSync(path.join(staleDir, 'signed-state.json'), JSON.stringify({ sequence: 3, keyId: firstBundle.keyId, acceptedAt: Date.now() }));
  const staleStatus = defs.init(staleDir, { publicKeyPem: publicPem });
  ok(!staleStatus.loaded && staleStatus.highestSequence === 3, 'An installed bundle older than the retained sequence is rejected while the higher watermark is preserved');
  await assert.rejects(() => defs.applySignedBundle(secondBundle), /highest previously accepted sequence/);
  ok(defs.getStatus().highestSequence === 3 && defs.count() === 0, 'A stale bundle cannot be reaccepted after fail-closed initialization');
  defs.init(defsDir, { publicKeyPem: publicPem });
  ok(defs.getStatus().loaded && defs.getStatus().sequence === 2, 'Restoring the current signed bundle restores its verified definitions');
  await assert.rejects(() => defs.readBoundedResponse(new Response('abcdef'), 5), /larger than the allowed size/);
  ok((await defs.readBoundedResponse(new Response('12345'), 5)).toString() === '12345', 'Feed response reader enforces a streaming size limit');
  defs.init(defsDir, { publicKeyPem: publicPem });
  ok(defs.has(feedHash1) && defs.has(archivePayloadHash) && defs.getStatus().sequence === 2, 'Only verified signed definitions persist and reload');
  const withoutKeyDir = path.join(tmp, 'no-key-defs');
  fs.mkdirSync(withoutKeyDir, { recursive: true });
  // Isolate this test from the developer's real app-pinned key. The production
  // default path is __dirname/trusted-definition-key.pem, which may correctly
  // exist in a developer checkout and must not make this negative test fail.
  const intentionallyMissingPublicKey = path.join(tmp, 'isolated-no-key', 'missing-trusted-definition-key.pem');
  const noKeyStatus = defs.init(withoutKeyDir, { publicKeyPath: intentionallyMissingPublicKey });
  ok(!noKeyStatus.keyConfigured && defs.count() === 0, 'Definitions fail closed when the explicitly configured pinned-key path is missing');
  assert.throws(() => defs.verifyBundle(JSON.stringify({ format: 'marsh-definition-bundle-v1', signature: 'AA==' })), /No trusted Ed25519 definition public key is configured/);
  ok(true, 'Definition verification refuses bundles when the isolated test has no pinned public key');
  defs.init(defsDir, { publicKeyPem: publicPem });
  ok(defs.getStatus().loaded && defs.has(feedHash1), 'Pinned-key initialization restores the verified bundle');

  const malformedDriverImage = write('samples/malformed-driver.sys', Buffer.from('synthetic-not-a-valid-driver-image'));
  const malformedDriverScan = await scanner.inspect(malformedDriverImage, {
    deepAudit: true, returnAssessment: true
  });
  const malformedDriverAssessment = DriverAudit.assess(driverInventory.items[0], malformedDriverScan);
  ok(malformedDriverScan?.pe?.valid === false &&
    malformedDriverAssessment.classification === 'structure-review' &&
    malformedDriverAssessment.blocked === false,
    'A malformed .sys image is explicitly reviewed instead of being classified clean or blocked');
  const parsedPE = PE.parse(validPEFixture(), 0x400);
  ok(parsedPE.valid && parsedPE.architecture === 'x64' && parsedPE.sections[0].executable, 'Bounded PE parser reads valid executable headers and section metadata');
  ok(!PE.parse(Buffer.from('not a PE')).valid, 'PE parser rejects non-PE input without executing it');
  const processAlerts = ProcessSignals.analyze([
    { pid: 10, parentPid: 1, name: 'WINWORD.EXE', file: 'C:\\Office\\WINWORD.EXE', commandLine: 'WINWORD.EXE' },
    { pid: 11, parentPid: 10, name: 'powershell.exe', file: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', commandLine: 'powershell.exe -enc ' + 'A'.repeat(80) }
  ]);
  ok(processAlerts.length === 1 && processAlerts[0].confidence === 'review-required' && !('commandLine' in processAlerts[0]), 'Process lineage scanner reports encoded PowerShell from Office without exposing full command lines');
  ok(ProcessSignals.analyze([{ pid: 20, parentPid: 4, name: 'powershell.exe', commandLine: 'powershell.exe -File maintenance.ps1' }]).length === 0, 'Benign standalone PowerShell is not flagged by process-lineage heuristics');
  const indirectProcessAlerts = ProcessSignals.analyze([
    { pid: 30, parentPid: 1, name: 'WINWORD.EXE', commandLine: 'WINWORD.EXE' },
    { pid: 31, parentPid: 30, name: 'cmd.exe', commandLine: 'cmd.exe' },
    { pid: 32, parentPid: 31, name: 'powershell.exe', commandLine: 'powershell.exe -enc ' + 'B'.repeat(80) }
  ]);
  ok(indirectProcessAlerts.length === 1 && /process chain/.test(indirectProcessAlerts[0].reason) && indirectProcessAlerts[0].parent === 'cmd.exe',
    'Process lineage detection follows bounded parent chains through an intermediate process');
  ok(ProcessSignals.analyze([
    { pid: 40, parentPid: 41, name: 'powershell.exe', commandLine: 'powershell.exe -enc ' + 'C'.repeat(80) },
    { pid: 41, parentPid: 40, name: 'cmd.exe', commandLine: 'cmd.exe' }
  ]).length === 0, 'Malformed cyclic process ancestry is bounded and does not create a trusted-app match');
  const navigationExtensionManifest = JSON.parse(fs.readFileSync(path.join(__dirname, '../browser-extension/manifest.json'), 'utf8'));
  ok(navigationExtensionManifest.version === require('../package.json').version && navigationExtensionManifest.version === '0.5.11', 'Browser extension version matches the desktop package release version 0.5.11');
  ok(navigationExtensionManifest.host_permissions.includes('http://*/*') && navigationExtensionManifest.host_permissions.includes('https://*/*') && !navigationExtensionManifest.optional_host_permissions, 'Browser extension requests the HTTP/HTTPS host access required for warning-page redirects');
  ok(MarshRules.normalizeDomains(['Example.COM.'])[0] === 'example.com', 'Browser extension normalizes valid trailing-dot domains like the desktop verifier');
  ok(MarshRules.normalizeThumbprints(['aa '.repeat(20)])[0] === 'AA'.repeat(20), 'Browser extension normalizes certificate thumbprints consistently');
  const extRules = MarshRules.makeRules(['malware.example', 'phishing.test']);
  ok(extRules.length === 2 && extRules.every(rule => rule.action.type === 'redirect' && rule.action.redirect.extensionPath === '/blocked.html'), 'Browser extension redirects signed malicious domains to the Marsh warning page');
  const reportedHostRule = MarshRules.makeRules(['0089.mywbe3.com'])[0];
  ok(reportedHostRule.condition.requestDomains[0] === '0089.mywbe3.com' && reportedHostRule.condition.resourceTypes.includes('main_frame') && reportedHostRule.action.type === 'redirect', 'Browser extension creates a top-level warning-page rule for the reported malicious hostname');
  ok(extRules.every(rule => rule.condition.requestDomains.length === 1 &&
    rule.condition.resourceTypes.includes('main_frame') &&
    rule.condition.resourceTypes.includes('sub_frame') &&
    rule.condition.resourceTypes.length === 13),
    'Browser extension domain rules explicitly cover top-level navigation, subframes and other request types');
  const extensionBackground = fs.readFileSync(path.join(__dirname, '../browser-extension/background.js'), 'utf8');
  const extensionPopup = fs.readFileSync(path.join(__dirname, '../browser-extension/popup.js'), 'utf8');
  ok(extensionBackground.includes('navigationRules: rules.filter') && extensionPopup.includes('status.navigationRules') && extensionBackground.includes("origins: ['http://*/*', 'https://*/*']") && extensionPopup.includes('status.siteAccess'),
    'Browser extension validates all-sites access required for signed warning-page redirects');
  ok(extensionBackground.includes('const REFRESH_INTERVAL_MINUTES = 30;') && (extensionBackground.match(/periodInMinutes: REFRESH_INTERVAL_MINUTES/g) || []).length === 2,
    'Signed definitions refresh every 30 minutes after install and browser startup');
  const desktopPublic = crypto.createPublicKey(fs.readFileSync(path.join(__dirname, '../engine/trusted-definition-key.pem'))).export({ type: 'spki', format: 'der' });
  const extensionPublic = crypto.createPublicKey(fs.readFileSync(path.join(__dirname, '../browser-extension/trusted-definition-key.pem'))).export({ type: 'spki', format: 'der' });
  ok(desktopPublic.equals(extensionPublic), 'Desktop engine and browser extension pin exactly the same Ed25519 definition key');
  const pinnedKeyId = crypto.createHash('sha256').update(extensionPublic).digest('hex').slice(0, 16);
  ok(pinnedKeyId === defs.keyIdFor(crypto.createPublicKey({ key: extensionPublic, format: 'der', type: 'spki' })), 'Browser extension pinned key ID follows the signed-bundle key ID algorithm');
  assert.throws(() => MarshRules.makeRules(Array.from({ length: 5001 }, (_, i) => `d${i}.example`)), /5,000-rule/);
  ok(true, 'Browser extension rejects signed domain lists above its explicit 5,000-rule limit');
  const nestedZip = zipFixture([{ name: 'payload.bin', contents: archivePayload }]);
  const outerZip = zipFixture([{ name: 'nested.zip', contents: nestedZip }]);
  const archivePath = write('samples/nested-archive.zip', outerZip);
  const nestedScan = await scanner.scan({ roots: [archivePath] });
  const nestedFinding = nestedScan.threats.find(item => item.signatureMatch && item.archiveEntry === 'payload.bin');
  const expectedArchiveHash = crypto.createHash('sha256').update(fs.readFileSync(archivePath)).digest('hex');
  ok(!!nestedFinding && nestedFinding.file === archivePath &&
    nestedFinding.displayFile.includes('nested.zip :: payload.bin') &&
    nestedFinding.sha256 === expectedArchiveHash &&
    nestedFinding.matchedContentSha256 === archivePayloadHash &&
    scanner.shouldAutoQuarantine(nestedFinding),
    'Nested ZIP signature matches retain the inner-member hash but use the verified outer-container hash for safe quarantine');
  ok(nestedScan.archiveEntriesInspected >= 2, 'Nested ZIP entries are recursively inspected without extraction');
  const allowArchiveContents = Buffer.from('trusted vendor installer placeholder');
  const allowArchiveHash = crypto.createHash('sha256').update(allowArchiveContents).digest('hex');
  await defs.applySignedBundle(makeBundle(3, { allowlistHashes: [cleanAllowHash, allowArchiveHash] }));
  const allowArchivePath = write('samples/signed-allowlist.zip', zipFixture([{ name: 'installer.pdf.exe', contents: allowArchiveContents }]));
  const allowArchiveScan = await scanner.scan({ roots: [allowArchivePath] });
  ok(!allowArchiveScan.threats.some(item => item.archiveEntry === 'installer.pdf.exe'), 'Signed clean-file hash allowlist suppresses heuristic-only findings inside archives');


const credentialSettings = {
  vtKey: 'legacy-virus-total-key',
  mbKey: 'legacy-obsolete-key'
};

const credentialProtector = {
  available: async () => true,
  encrypt: async value =>
    Buffer.from('protected:' + value).toString('base64'),
  decrypt: async value =>
    Buffer.from(value, 'base64').toString('utf8').replace(/^protected:/, '')
};

const credentials = SecretStore.create(credentialSettings, credentialProtector);

ok(
  (await credentials.init()).length === 0 &&
  credentials.get('vtKey') === 'legacy-virus-total-key' &&
  credentials.get('mbKey') === 'legacy-obsolete-key',
  'Legacy API keys migrate into protected credential storage'
);

ok(
  !Object.prototype.hasOwnProperty.call(credentialSettings, 'vtKey') &&
  !Object.prototype.hasOwnProperty.call(credentialSettings, 'mbKey') &&
  !!credentialSettings.vtKeyProtected &&
  !!credentialSettings.mbKeyProtected,
  'API keys are not retained in plaintext settings'
);

const credentialsReloaded = SecretStore.create(credentialSettings, credentialProtector);
await credentialsReloaded.init();

ok(
  credentialsReloaded.get('vtKey') === 'legacy-virus-total-key' &&
  credentialsReloaded.get('mbKey') === 'legacy-obsolete-key',
  'OS-protected API credentials can be reloaded'
);

const unavailableCredentials = SecretStore.create(credentialSettings, {
  ...credentialProtector,
  available: async () => false
});

const unavailableWarnings = await unavailableCredentials.init();

ok(
  unavailableWarnings.length === 2 &&
  unavailableCredentials.get('vtKey') === '' &&
  unavailableCredentials.get('mbKey') === '',
  'Unavailable secure storage never exposes encrypted credentials as plaintext'
);

await assert.rejects(
  () => unavailableCredentials.set('vtKey', 'new-key'),
  /secure credential storage is unavailable/
);

await assert.rejects(
  () => unavailableCredentials.set('mbKey', 'new-key'),
  /secure credential storage is unavailable/
);

ok(
  !!credentialSettings.vtKeyProtected &&
  !!credentialSettings.mbKeyProtected,
  'Failed credential writes preserve existing encrypted values'
);

  // Electron 45+ safeStorage.decryptStringAsync resolves to { result, shouldReEncrypt }.
  const asyncSafeStorage = {
    isAsyncEncryptionAvailable: async () => true,
    encryptStringAsync: async value => Buffer.from('new:' + value, 'utf8'),
    decryptStringAsync: async encrypted => ({ result: Buffer.from(encrypted).toString('utf8').replace(/^old:/, ''), shouldReEncrypt: true })
  };
  const adapters = SafeStorageAdapters.create(asyncSafeStorage);
  ok(await adapters.available(), 'Electron async safeStorage availability is awaited');
  const oldCredentialCipher = Buffer.from('old:api-secret', 'utf8').toString('base64');
  const openedCredential = await adapters.credential.decrypt(oldCredentialCipher);
  ok(openedCredential.value === 'api-secret' && openedCredential.reEncryptedValue === Buffer.from('new:api-secret').toString('base64'),
    'Async safeStorage object results are unwrapped and key rotation is re-encrypted');
  const rotationSettings = { vtKeyProtected: oldCredentialCipher };
  const rotationStore = SecretStore.create(rotationSettings, adapters.credential);
  await rotationStore.init();
  ok(rotationStore.get('vtKey') === 'api-secret' && rotationSettings.vtKeyProtected === Buffer.from('new:api-secret').toString('base64'),
    'SecretStore persists safeStorage key rotation after successfully opening the credential');
  const quarantineKey = crypto.randomBytes(32);
  const oldQuarantineCipher = Buffer.from('old:' + quarantineKey.toString('base64'), 'utf8').toString('base64');
  const openedQuarantineKey = await adapters.quarantine.decrypt(oldQuarantineCipher);
  ok(Buffer.isBuffer(openedQuarantineKey.key) && openedQuarantineKey.key.equals(quarantineKey) &&
    openedQuarantineKey.reEncryptedValue === Buffer.from('new:' + quarantineKey.toString('base64')).toString('base64'),
    'Quarantine safeStorage decrypt unwraps the async result and validates the 32-byte key');
  const legacySyncAdapters = SafeStorageAdapters.create({
    isEncryptionAvailable: () => true,
    encryptString: value => Buffer.from('sync:' + value),
    decryptString: encrypted => Buffer.from(encrypted).toString('utf8').replace(/^sync:/, '')
  });
  ok(await legacySyncAdapters.credential.decrypt(Buffer.from('sync:legacy').toString('base64')) === 'legacy',
    'SafeStorage adapter retains compatibility with legacy synchronous APIs');
  await assert.rejects(() => adapters.quarantine.decrypt(Buffer.from('old:' + Buffer.from('not-a-32-byte-key').toString('base64')).toString('base64')), /exactly 32 bytes/);
  ok(true, 'Malformed or wrong-length decrypted quarantine keys are rejected');

  // Legacy key migration test: encrypted key storage keeps pre-existing quarantine readable.
  const qdir = path.join(tmp, 'quarantine');
  await quarantine.init(qdir);
  const toQuarantine = write('samples/to-quarantine.txt', 'quarantine content');
  const expected = crypto.createHash('sha256').update(fs.readFileSync(toQuarantine)).digest('hex');
  const item = await quarantine.add(toQuarantine, 'test file', 60, expected);
  ok(!fs.existsSync(toQuarantine), 'Quarantine removes the original after a successful encrypted copy');
  ok(!fs.readFileSync(path.join(qdir, item.id + '.quar')).includes(Buffer.from('quarantine content')), 'Quarantine payload is encrypted at rest');
  ok((await quarantine.list()).length === 1, 'Quarantine metadata is listed');
  const protector = {
    available: async () => true,
    encrypt: async key => Buffer.from(key).toString('base64'),
    decrypt: async encoded => Buffer.from(encoded, 'base64')
  };
  await quarantine.init(qdir, protector);
  ok(fs.existsSync(path.join(qdir, '.key.osprotected')) && !fs.existsSync(path.join(qdir, '.key')), 'Legacy quarantine key migrates to protected-key storage');
  const rotatedQDir = path.join(tmp, 'quarantine-rotated'); fs.mkdirSync(rotatedQDir, { recursive: true });
  const rotatedQKey = crypto.randomBytes(32);
  fs.writeFileSync(path.join(rotatedQDir, '.key.osprotected'), 'old-protected-key');
  await quarantine.init(rotatedQDir, {
    available: async () => true,
    encrypt: async value => 'encrypted:' + Buffer.from(value).toString('base64'),
    decrypt: async () => ({ key: rotatedQKey, reEncryptedValue: 'new-protected-key' })
  });
  ok(fs.readFileSync(path.join(rotatedQDir, '.key.osprotected'), 'utf8') === 'new-protected-key',
    'Quarantine key storage atomically persists a rotated protected key after successful validation');
  const rotatedSource = write('samples/rotated-key-quarantine.txt', 'rotation-safe quarantine');
  const rotatedItem = await quarantine.add(rotatedSource, 'rotation test', 80);
  const rotatedRestore = await quarantine.restore(rotatedItem.id);
  ok(fs.readFileSync(rotatedRestore, 'utf8') === 'rotation-safe quarantine',
    'Quarantine remains readable after safeStorage key rotation');
  await quarantine.init(qdir, protector); // Resume the original fixture directory for legacy restore checks.
  const restored = await quarantine.restore(item.id);
  ok(fs.readFileSync(restored, 'utf8') === 'quarantine content', 'Quarantine restore authenticates and returns identical bytes');
  ok((await quarantine.list()).length === 0, 'Restore removes the quarantine entry');
  const archiveBytesBeforeQuarantine = fs.readFileSync(archivePath);
  const archiveQuarantineItem = await quarantine.add(archivePath, 'nested archive signature match', 100, expectedArchiveHash);
  ok(!fs.existsSync(archivePath), 'A signature-matched archive container is removed only after its verified container hash is encrypted');
  const restoredArchivePath = await quarantine.restore(archiveQuarantineItem.id);
  ok(fs.readFileSync(restoredArchivePath).equals(archiveBytesBeforeQuarantine),
    'Archive quarantine restores the complete original container byte-for-byte');

  const legacyKey = Buffer.from(fs.readFileSync(path.join(qdir, '.key.osprotected'), 'utf8'), 'base64');
  const legacyId = crypto.randomUUID(), legacyIv = crypto.randomBytes(12), legacyPlain = Buffer.from('legacy v1 quarantine entry');
  const legacyCipher = crypto.createCipheriv('aes-256-gcm', legacyKey, legacyIv);
  const legacyEncrypted = Buffer.concat([legacyCipher.update(legacyPlain), legacyCipher.final()]);
  const legacyOrigin = path.join(tmp, 'legacy-restore.txt');
  fs.writeFileSync(path.join(qdir, legacyId + '.quar'), legacyEncrypted);
  fs.writeFileSync(path.join(qdir, legacyId + '.json'), JSON.stringify({ id: legacyId, name: 'legacy.txt', origin: legacyOrigin, threat: 'legacy', score: 60, size: legacyPlain.length, date: Date.now(), sha256: crypto.createHash('sha256').update(legacyPlain).digest('hex'), iv: legacyIv.toString('hex'), tag: legacyCipher.getAuthTag().toString('hex') }));
  const legacyRestored = await quarantine.restore(legacyId);
  ok(fs.readFileSync(legacyRestored).equals(legacyPlain), 'Legacy pre-v2 quarantine entries still restore after metadata authentication is introduced');
  const protectedKeyBeforeUnavailable = fs.readFileSync(path.join(qdir, '.key.osprotected'), 'utf8');
  await assert.rejects(() => quarantine.init(qdir, { available: async () => false, encrypt: async x => x, decrypt: async x => x }), /secure key storage is unavailable/);
  ok(!fs.existsSync(path.join(qdir, '.key')) && fs.readFileSync(path.join(qdir, '.key.osprotected'), 'utf8') === protectedKeyBeforeUnavailable,
    'Unavailable DPAPI storage cannot create a replacement plaintext key or overwrite the existing protected quarantine key');

  // Reopen the legitimate key to continue testing in this process after the fail-closed case.
  await quarantine.init(qdir, protector);
  const tamperSource = write('samples/tamper-source.txt', 'authenticated quarantine payload');
  const tamperItem = await quarantine.add(tamperSource, 'tamper test', 100);
  const encryptedPath = path.join(qdir, tamperItem.id + '.quar');
  const encryptedBytes = fs.readFileSync(encryptedPath); encryptedBytes[encryptedBytes.length - 1] ^= 0xff; fs.writeFileSync(encryptedPath, encryptedBytes);
  await assert.rejects(() => quarantine.restore(tamperItem.id), /could not be authenticated or restored/);
  ok((await quarantine.list()).some(x => x.id === tamperItem.id) && !fs.existsSync(tamperSource), 'Tampered quarantine payload is rejected and retained rather than restored');
  await quarantine.remove(tamperItem.id);
  const metadataSource = write('samples/metadata-source.txt', 'metadata-bound payload');
  const metadataItem = await quarantine.add(metadataSource, 'metadata test', 90);
  const metadataFile = path.join(qdir, metadataItem.id + '.json');
  const alteredMeta = JSON.parse(fs.readFileSync(metadataFile, 'utf8'));
  alteredMeta.origin = path.join(tmp, 'attacker-controlled-restore-target.txt');
  fs.writeFileSync(metadataFile, JSON.stringify(alteredMeta));
  await assert.rejects(() => quarantine.restore(metadataItem.id), /could not be authenticated or restored/);
  ok(!fs.existsSync(alteredMeta.origin) && (await quarantine.list()).some(x => x.id === metadataItem.id), 'Authenticated quarantine metadata prevents a changed restore destination');
  await quarantine.remove(metadataItem.id);
  const changing = write('samples/change-after-scan.txt', 'before');
  const oldHash = crypto.createHash('sha256').update('before').digest('hex');
  fs.writeFileSync(changing, 'after');
  await assert.rejects(() => quarantine.add(changing, 'TOCTOU test', 50, oldHash), /changed after it was scanned/);
  ok(fs.existsSync(changing), 'File changed after scanning is not quarantined using stale scan results');

  vault.init(path.join(tmp, 'vault.json'));
  assert.throws(() => vault.unlock('short'), /at least 12/); passed++; console.log('  ok  New password vaults require a 12-character master password');
  vault.unlock('correct horse battery');
  vault.save([{ site: 'example.test', user: 'me', pass: 'p4ss' }]);
  vault.lock();
  assert.throws(() => vault.unlock('wrong password!!'), /Wrong master/); passed++; console.log('  ok  Vault rejects a wrong password');
  vault.unlock('correct horse battery');
  ok(vault.list()[0].pass === 'p4ss', 'Vault round-trips an entry');
  ok(!fs.readFileSync(path.join(tmp, 'vault.json'), 'utf8').includes('p4ss'), 'Vault file does not contain the plain password');
  assert.throws(() => { vault.lock(); vault.list(); }, /locked/); passed++; console.log('  ok  Locked vault refuses to list');

  const shredFile = write('shred-me.txt', crypto.randomBytes(300000));
  await tools.shred(shredFile);
  ok(!fs.existsSync(shredFile), 'Shredder removes the selected file');
  if (process.platform !== 'win32') {
    const linkedTarget = write('do-not-shred.txt', 'keep me');
    const linkedPath = path.join(tmp, 'linked-file'); fs.symlinkSync(linkedTarget, linkedPath);
    await assert.rejects(() => tools.shred(linkedPath), /regular file/);
    ok(fs.readFileSync(linkedTarget, 'utf8') === 'keep me', 'Shredder refuses symbolic links and leaves their targets untouched');
  }

  const junkDir = path.join(tmp, 'junk');
  fs.mkdirSync(junkDir);
  const oldFile = write('junk/old.tmp', 'x'.repeat(5000));
  fs.utimesSync(oldFile, new Date(Date.now() - 86400000), new Date(Date.now() - 86400000));
  fs.writeFileSync(path.join(junkDir, 'new.tmp'), 'fresh');
  const junkResult = await tools.junk([junkDir], { clean: true });
  ok(junkResult.files === 1 && !fs.existsSync(oldFile) && fs.existsSync(path.join(junkDir, 'new.tmp')), 'Junk cleaner leaves recent files alone');

  const hosts = write('hosts', '127.0.0.1 localhost\n');
  const badList = write('blocklist-invalid.txt', 'evil.example\nnot a domain\nlocalhost.localdomain\nfoo..example\n');
  await assert.rejects(() => tools.webSet(true, badList, hosts), /invalid domain/);
  ok(fs.readFileSync(hosts, 'utf8').trim() === '127.0.0.1 localhost', 'Web shield refuses a tampered list instead of silently applying a partial blocklist');
  const list = write('blocklist.txt', 'evil.example\nbad.example.net\n');
  ok(await tools.webSet(true, list, hosts, ['evil.example', 'bad.example.net']) === 2 && /0\.0\.0\.0 evil\.example/.test(fs.readFileSync(hosts, 'utf8')), 'Web shield applies only the exact expected signed-definition domain list');
  await tools.webSet(false, list, hosts);
  ok(fs.readFileSync(hosts, 'utf8').trim() === '127.0.0.1 localhost', 'Web shield removes only its own marked hosts entries');
  await assert.rejects(() => tools.webSet(true, list, hosts, ['different.example']), /does not match/);
  ok(true, 'Web shield refuses a local blocklist that differs from the active signed definitions');
  const toolsSource = fs.readFileSync(path.join(__dirname, '../engine/tools.js'), 'utf8');
  ok(toolsSource.includes('[System.IO.File]::Replace($source, $destination, $backup, $true)') &&
    toolsSource.includes('Windows could not safely replace the hosts file'),
    'Windows hosts updates use ReplaceFile with a recoverable backup and a clear permission error');
  const tooManyDomains = Array.from({ length: tools.MAX_HOSTS_DOMAINS + 1 }, (_, index) => `d${index}.example`);
  await assert.rejects(() => tools.writeBlocklist(tooManyDomains, path.join(tmp, 'oversize-blocklist.txt')), /exceeds the/);
  ok(true, 'Web shield rejects oversized signed lists instead of silently truncating them');
  if (process.platform !== 'win32') { await assert.rejects(() => tools.defenderStatus(), /Windows only/); ok(true, 'Defender status function clearly reports its Windows-only requirement'); }

  // Ransomware decoys must be unique per session and must not adopt or delete a pre-existing file.
  const ransomDir = path.join(tmp, 'ransom-folder'); fs.mkdirSync(ransomDir);
  const legacyDecoy = path.join(ransomDir, '.~marsh-canary.docx'); fs.writeFileSync(legacyDecoy, 'user-owned file');
  const stopRansom = realtime.ransom([ransomDir], () => {});
  const decoyName = fs.readdirSync(ransomDir).find(name => realtime.isCanaryPath(name));
  const initialRansomStatus = stopRansom.status();
  ok(initialRansomStatus.watching === 1 && initialRansomStatus.canaries === 1 && initialRansomStatus.failed === 0,
    'Ransomware monitor reports only live folder watchers and created decoys');
  ok(!!decoyName && fs.readFileSync(legacyDecoy, 'utf8') === 'user-owned file', 'Ransomware monitor creates a fresh unique decoy without adopting an existing file');
  ok(realtime.isCanaryPath(decoyName) && !realtime.isCanaryPath(legacyDecoy), 'Only random Marsh decoy filenames are excluded from normal file scanning');
  stopRansom();
  const stoppedRansomStatus = stopRansom.status();
  ok(stoppedRansomStatus.watching === 0 && stoppedRansomStatus.canaries === 1, 'Stopped ransomware monitor no longer reports a live watcher');
  ok(!fs.existsSync(path.join(ransomDir, decoyName)) && fs.existsSync(legacyDecoy), 'Monitor removes only its unchanged session decoy and preserves the pre-existing file');

  const ransomTamperDir = path.join(tmp, 'ransom-tamper-folder');
  fs.mkdirSync(ransomTamperDir);
  const ransomTamperAlerts = [];
  const stopTamperMonitor = realtime.ransom([ransomTamperDir], message => ransomTamperAlerts.push(message));
  const tamperDecoyName = fs.readdirSync(ransomTamperDir).find(name => realtime.isCanaryPath(name));
  const tamperDecoyPath = path.join(ransomTamperDir, tamperDecoyName);
  clearTestCanaryHiddenAttribute(tamperDecoyPath);
  fs.writeFileSync(tamperDecoyPath, 'harmless synthetic tamper fixture');
  const alertDeadline = Date.now() + 2500;
  while (!ransomTamperAlerts.length && Date.now() < alertDeadline) {
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  ok(ransomTamperAlerts.some(message => /decoy file was changed or removed/.test(message)),
    'Changing a Marsh canary in a temporary test folder produces a ransomware activity alert');
  stopTamperMonitor();
  ok(fs.existsSync(tamperDecoyPath),
    'A modified canary is preserved for review rather than silently deleted during shutdown');
  fs.unlinkSync(tamperDecoyPath);

  const multiRansomA = path.join(tmp, 'ransom-multi-a');
  const multiRansomB = path.join(tmp, 'ransom-multi-b');
  fs.mkdirSync(multiRansomA); fs.mkdirSync(multiRansomB);
  const multiRansomAlerts = [];
  const stopMultiRansom = realtime.ransom([multiRansomA, multiRansomB], message => multiRansomAlerts.push(message));
  const multiDecoyA = path.join(multiRansomA, fs.readdirSync(multiRansomA).find(name => realtime.isCanaryPath(name)));
  const multiDecoyB = path.join(multiRansomB, fs.readdirSync(multiRansomB).find(name => realtime.isCanaryPath(name)));
  clearTestCanaryHiddenAttribute(multiDecoyA);
  clearTestCanaryHiddenAttribute(multiDecoyB);
  fs.writeFileSync(multiDecoyA, 'temporary tamper A');
  fs.writeFileSync(multiDecoyB, 'temporary tamper B');
  const multiAlertDeadline = Date.now() + 3000;
  while (multiRansomAlerts.length < 2 && Date.now() < multiAlertDeadline) {
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  ok(multiRansomAlerts.length >= 2 &&
    multiRansomAlerts.some(message => message.includes(multiRansomA)) &&
    multiRansomAlerts.some(message => message.includes(multiRansomB)),
    'Separate folder canary tampering produces separate alerts without cross-folder throttling');
  stopMultiRansom();
  for (const file of [multiDecoyA, multiDecoyB]) fs.unlinkSync(file);

  const oldProfile = path.join(tmp, 'old-profile'); fs.mkdirSync(oldProfile);
  fs.writeFileSync(path.join(oldProfile, 'state.json'), JSON.stringify({ stats: { threats: 9, files: 123, scans: 4, defsUpdated: 123456 }, settings: { shields: {} }, log: [] }));
  store.init(oldProfile);
  ok(store.get().stats.threats === 0 && store.get().stats.defsUpdated === null && store.get().stats.files === 123, 'Legacy ambiguous security counters are reset while real file totals are preserved');
  store.flush();
  ok(JSON.parse(fs.readFileSync(path.join(oldProfile, 'state.json'), 'utf8')).stats.schemaVersion === 2, 'Dashboard statistics schema migration is persisted');

  fs.rmSync(tmp, { recursive: true, force: true });
  
// Release branding and installer assets must remain present and consistent.
const uiHtml = fs.readFileSync(path.join(__dirname, '../app/index.html'), 'utf8');
const uiBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json'), 'utf8'));
ok(pkg.version === '0.5.11', 'Release package uses version 0.5.11');
ok(pkg.devDependencies['electron-builder'] === '27.0.0-alpha.18' && pkg.overrides['electron-winstaller'] === '5.4.4' && pkg.overrides['@electron/rebuild']['node-gyp'] === '^13.2.0', 'Build toolchain uses the patched prerelease dependency set');
ok(Array.isArray(pkg.build.fileOptions.files) && Array.isArray(pkg.build.fileOptions.extraResources) && !Object.hasOwn(pkg.build, 'files') && !Object.hasOwn(pkg.build, 'extraResources'), 'Electron Builder v27 fileOptions migration is complete');
ok(pkg.scripts.audit.includes('--audit-level=moderate'), 'Dependency audit gate blocks moderate and higher advisories');
ok(uiBridge.includes('Supplemental protection active') && !uiHtml.includes('Your Device is Marsh-Secured') && !uiBridge.includes('Your Device is Marsh-Secured'), 'Dashboard reports supplemental protection without claiming the device is fully secured');
for (const asset of ['logo-mark.png', 'shield-mark.png', 'icon.png', 'icon.ico']) {
  ok(fs.existsSync(path.join(__dirname, '../assets', asset)) && fs.statSync(path.join(__dirname, '../assets', asset)).size > 1000, `Brand asset exists: ${asset}`);
}
ok(uiHtml.includes('../assets/logo-mark.png') && uiBridge.includes('../assets/shield-mark.png'), 'UI uses supplied monogram and shield emblem assets');
const extensionManifest = JSON.parse(fs.readFileSync(path.join(__dirname, '../browser-extension/manifest.json'), 'utf8'));
const extensionIconPaths = [extensionManifest.action.default_icon['16'], extensionManifest.action.default_icon['48'], extensionManifest.action.default_icon['128'], extensionManifest.icons['16'], extensionManifest.icons['48'], extensionManifest.icons['128']];
ok(extensionIconPaths.every(relative => fs.existsSync(path.join(__dirname, '../browser-extension', relative))), 'Browser extension manifest references icons that are present in the package');
const allowedBlock = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8').match(/const INVOKE_CHANNELS = new Set\(\[([\s\S]*?)\]\);/);
const allowedChannels = new Set(allowedBlock ? [...allowedBlock[1].matchAll(/'([^']+)'/g)].map(match => match[1]) : []);
const mainChannels = new Set([...fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8').matchAll(/H\('([^']+)'/g)].map(match => match[1]));
const uiChannels = [...uiBridge.matchAll(/call\('([^']+)'/g)].map(match => match[1]);
ok(uiChannels.every(channel => allowedChannels.has(channel)), 'Every renderer IPC call is explicitly allowlisted in the preload bridge');
ok(uiChannels.every(channel => mainChannels.has(channel)), 'Every renderer IPC call has a registered main-process handler');
const htmlScriptHashes = [...uiHtml.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map(match => 'sha256-' + crypto.createHash('sha256').update(match[1], 'utf8').digest('base64'));
const htmlCsp = (uiHtml.match(/Content-Security-Policy" content="([^"]+)"/i) || [])[1] || '';
ok(htmlScriptHashes.every(hash => htmlCsp.includes("'" + hash + "'")) && /(?:^|;)\s*script-src\s[^;]*'self'/.test(htmlCsp) && !/(?:^|;)\s*script-src\s[^;]*'unsafe-inline'/.test(htmlCsp), 'Content Security Policy allows only self-hosted dashboard scripts and hashes any remaining inline scripts');
ok(/grid-template-rows:minmax\(0,1fr\) 76px/.test(uiHtml) && /main\{grid-column:1;grid-row:1/.test(uiHtml) && /navwrap\{grid-column:1;grid-row:2/.test(uiHtml), 'Dashboard explicitly places scrollable main content above a persistent bottom navigation bar');
ok(uiBridge.includes('Promise.allSettled') && uiBridge.includes("call('quar:status')") && uiBridge.includes("addEventListener('click', () => refresh()"), 'Dashboard loads statistics independently and exposes a retryable data refresh');
ok(uiBridge.includes('Secure preload bridge is unavailable') && uiBridge.includes('Application bridge unavailable'), 'Dashboard reports a missing preload bridge instead of silently remaining in a loading state');
ok(allowedChannels.has('defs:signed') && !allowedChannels.has('defs:hashes') && !allowedChannels.has('defs:malwarebazaar'), 'Preload exposes signed updates but no obsolete unsigned update routes');
ok(allowedChannels.has('quar:status') && mainChannels.has('quar:status'), 'Quarantine status is explicitly exposed and handled for dashboard diagnostics');
ok(uiBridge.includes("button.disabled = true") && uiBridge.includes("b.disabled = false"), 'Tool actions remain disabled until the secure application bridge wires their implementations');


  // Optional tools must expose real, constrained integrations rather than fake switches.
  ok(tools.validateVpnProfileName('Work VPN') === 'Work VPN', 'Windows VPN profile names are accepted as plain data');
  assert.throws(() => tools.validateVpnProfileName('Bad\nProfile'), /Invalid Windows VPN profile/);
  ok(true, 'Windows VPN profile names reject control characters');
  assert.throws(() => tools.validateVpnProfileName(''), /Invalid Windows VPN profile/);
  ok(true, 'Windows VPN profile names reject empty values');
  const vpnRows = tools.normalizeVpnProfiles([
    { Name: 'Work VPN', ServerAddress: 'vpn.example.test', ConnectionStatus: 'Disconnected', Scope: 'User', SplitTunneling: false },
    { Name: 'Work VPN', ServerAddress: 'duplicate.example.test', ConnectionStatus: 'Connected', Scope: 'User' },
    { Name: 'Invalid\nName', ServerAddress: 'bad.example.test', Scope: 'User' },
    { Name: 'Company VPN', ServerAddress: 'vpn.company.test', ConnectionStatus: 'Connected', Scope: 'All users', SplitTunneling: true }
  ]);
  ok(vpnRows.length === 2 && vpnRows[0].name === 'Work VPN' && vpnRows[1].splitTunneling, 'VPN profile normalization bounds, sanitizes and deduplicates profile data');
  const privacyRows = tools.normalizePrivacyRows([
    { Capability: 'webcam', App: 'Example.App', Permission: 'Allow', Scope: 'Current user', LastUsedStart: '2026-01-01T00:00:00Z' },
    { Capability: 'microphone', App: 'Denied.App', Permission: 'Deny' },
    { Capability: 'location', App: 'Other.App', Permission: 'Allow' },
    { Capability: 'webcam', App: 'Bad\nApp', Permission: 'Allow' }
  ]);
  ok(privacyRows.length === 3 && privacyRows[0].capability === 'webcam' && privacyRows[0].permission === 'allow', 'Privacy audit normalizes camera/microphone registry records only');
  ok(privacyRows.every(row => row.app.length <= 500), 'Privacy audit bounds application labels before rendering');
  if (process.platform !== 'win32') {
    await assert.rejects(() => tools.vpnProfiles(), /Windows only/);
    ok(true, 'Windows VPN inventory is explicitly unavailable off Windows');
    await assert.rejects(() => tools.privacyAudit(), /Windows only/);
    ok(true, 'Camera/microphone access audit is explicitly unavailable off Windows');
  }

  const toolsDashboard = fs.readFileSync(path.join(__dirname, '../app/dashboard.js'), 'utf8');
  const toolsBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
  ok(toolsDashboard.includes('Email attachment scanner') && toolsBridge.includes("setTool('Email attachment scanner'"), 'Email attachment scanning has an actionable dashboard card and local scanner handler');
  ok(toolsDashboard.includes('Camera & microphone privacy') && toolsBridge.includes("setTool('Camera & microphone privacy'"), 'Camera/microphone privacy audit has an actionable dashboard card and Windows handlers');
  ok(toolsDashboard.includes('Windows VPN connections') && toolsBridge.includes("setTool('Windows VPN connections'"), 'Windows VPN profile management has an actionable dashboard card and Windows handlers');
  ok(!toolsBridge.includes('Not in this version') && !toolsDashboard.includes('Not implemented in this build'), 'Former coming-soon protection switches are removed instead of presented as inactive controls');
  const preloadText = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8');
  const mainText = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
  const ipcChannels = ['attachments:scan','vpn:list','vpn:connect','vpn:disconnect','vpn:settings','privacy:audit','privacy:open'];
  const allowed = new Set([...((preloadText.match(/const INVOKE_CHANNELS = new Set\(\[([\s\S]*?)\]\);/) || [])[1] || '').matchAll(/'([^']+)'/g)].map(x => x[1]));
  for (const channel of ipcChannels) {
    ok(allowed.has(channel), `Preload explicitly allowlists ${channel}`);
    ok(mainText.includes(`H('${channel}'`), `Main process implements ${channel}`);
  }

const managerDisabledMain = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const managerDisabledPreload = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8');
const managerDisabledBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(!managerDisabledBridge.includes("setTool('Password vault'") && !managerDisabledPreload.includes("'vault:status'") && !managerDisabledMain.includes("H('vault:status'"), 'Password manager UI and main-process IPC are not exposed');
ok(managerDisabledBridge.includes("setTool('Password breach check'"), 'Separate password breach check remains distinct from a password manager');

const postureMain = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const posturePreload = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8');
const postureBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
const postureHtml = fs.readFileSync(path.join(__dirname, '../app/index.html'), 'utf8');
const postureTools = fs.readFileSync(path.join(__dirname, '../engine/tools.js'), 'utf8');
const postureStart = postureTools.indexOf('async function securityPosture()');
const postureEnd = postureTools.indexOf('async function defenderUpdate()', postureStart);
const postureRoutine = postureStart >= 0 && postureEnd > postureStart ? postureTools.slice(postureStart, postureEnd) : '';
ok(postureMain.includes("H('security:posture', () => T.securityPosture())") &&
  posturePreload.includes("'security:posture'") && postureBridge.includes("call('security:posture')") &&
  postureHtml.includes('platformSecurityCard'),
  'Windows security posture is connected through the main process, restricted preload, and Protection UI');
ok(postureRoutine.includes('Confirm-SecureBootUEFI') && postureRoutine.includes('Win32_DeviceGuard') &&
  postureRoutine.includes('Get-MpComputerStatus') && !/Set-MpPreference|reg\s+add|bcdedit/i.test(postureRoutine),
  'Windows posture assessment reads platform controls without changing boot, Defender or registry settings');

const defenderEnableTools = fs.readFileSync(path.join(__dirname, '../engine/tools.js'), 'utf8');
const defenderEnableMain = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const defenderEnablePreload = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8');
const defenderEnableUi = fs.readFileSync(path.join(__dirname, '../app/index.html'), 'utf8');
const enableStart = defenderEnableTools.indexOf('async function enableDefenderProtection()');
const enableEnd = defenderEnableTools.indexOf('async function runningProcesses()', enableStart);
const enableRoutine = enableStart >= 0 && enableEnd > enableStart ? defenderEnableTools.slice(enableStart, enableEnd) : '';
ok(enableRoutine.includes('Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false') &&
  enableRoutine.includes('-EnableControlledFolderAccess Enabled') && enableRoutine.includes('-EnableNetworkProtection Enabled') && enableRoutine.includes('Get-MpComputerStatus') && enableRoutine.includes('$status.AntivirusEnabled') &&
  !/DisableTamperProtection|Add-MpPreference|Remove-MpPreference/.test(enableRoutine),
  'Defender activation requests real-time, behavior, script, CFA and Network Protection without weakening Tamper Protection or replacing allowlists');
ok(defenderEnableMain.includes("H('defender:enable-protection'") && defenderEnablePreload.includes("'defender:enable-protection'") &&
  defenderEnableUi.includes('enableDefenderProtection'),
  'Defender activation uses a guarded main-process IPC route and confirmed UI');
const nativeSource = fs.readFileSync(path.join(__dirname, '../native-service/src/service.cpp'), 'utf8');
const nativeCmake = fs.readFileSync(path.join(__dirname, '../native-service/CMakeLists.txt'), 'utf8');
const nativePreload = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8');
const nativeMain = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const nativeClient = fs.readFileSync(path.join(__dirname, '../engine/nativeServiceClient.js'), 'utf8');
const nativeClientSource = fs.readFileSync(path.join(__dirname, '../native-service/src/client.cpp'), 'utf8');
ok(nativeSource.includes('StartServiceCtrlDispatcherW') && nativeSource.includes('RegisterServiceCtrlHandlerW'), 'Native C++ component has a real Windows Service Control Manager entry point');
ok(nativeSource.includes('CreateNamedPipeW') && nativeSource.includes('FILE_FLAG_FIRST_PIPE_INSTANCE') && nativeSource.includes('PIPE_REJECT_REMOTE_CLIENTS') && nativeSource.includes('D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)'), 'Native service pipe rejects remote clients and uses a restrictive local security descriptor');
ok(nativeSource.includes('WinVerifyTrust') && nativeSource.includes('WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT') && nativeSource.includes('WTD_CACHE_ONLY_URL_RETRIEVAL'), 'Native service uses WinVerifyTrust with an explicit cached-chain revocation policy');
ok(nativeSource.includes('FILE_SHARE_READ') && nativeSource.includes('FILE_FLAG_OPEN_REPARSE_POINT') && nativeSource.includes('GetFinalPathNameByHandleW'), 'Native Authenticode keeps a stable file handle and resolves the final local path before trust verification');
ok(nativeSource.includes('kMaxRequestBytes') && nativeSource.includes('kMaxAuthenticodeFileBytes') && nativeSource.includes('Only absolute local drive paths'), 'Native service bounds requests and only verifies bounded local file paths');
ok(nativeSource.includes('UNSUPPORTED_COMMAND') && !nativeSource.includes('CreateProcessW') && !nativeSource.includes('ShellExecuteW'), 'Native IPC exposes no arbitrary command execution operation');
ok(nativeClientSource.includes('GetNamedPipeServerProcessId') && nativeClientSource.includes('QueryServiceStatusEx') && nativeClientSource.includes('lpServiceStartName') && nativeClientSource.includes('NT AUTHORITY\\\\LocalService') && nativeClientSource.includes('SERVICE_WIN32_OWN_PROCESS'), 'Native client authenticates the pipe server using SCM PID, own-process type, protected executable path and LocalService account');
ok(!/\bOpenProcess\s*\(/.test(nativeClientSource) && !nativeClientSource.includes('QueryFullProcessImageNameW'), 'Native client does not require interactive users to query the LocalService process object');
ok(nativeClientSource.includes('status.dwProcessId != serverPid') && nativeClientSource.includes('config->dwServiceType & SERVICE_WIN32_OWN_PROCESS'), 'Native client binds the connected pipe PID to the dedicated running SCM service');
ok(nativeCmake.includes('cxx_std_17') && nativeCmake.includes('/W4 /WX') && nativeCmake.includes('Wintrust'), 'Native service build uses C++17, warnings-as-errors and explicit Windows trust libraries');
ok(nativeCmake.includes('target_link_libraries(MarshProtectionService PRIVATE Advapi32 Crypt32 Wintrust)') && !nativeCmake.includes('Softpub') && nativeSource.includes('#include <softpub.h>') && !nativeSource.includes('Softpub.lib'), 'WinVerifyTrust links only Wintrust.lib while retaining the Softpub.h definitions header');
ok(nativePreload.includes("'native-service:status'") && nativeMain.includes("H('native-service:status'") && nativeClient.includes('--status') && nativeClientSource.includes('MAV1 STATUS'), 'Native service status is connected through an explicitly allowlisted Electron IPC route');
ok(fs.existsSync(path.join(__dirname, '../native-service/install-service.bat')) && fs.existsSync(path.join(__dirname, '../native-service/install-service.ps1')) && fs.existsSync(path.join(__dirname, '../native-service/rollback-service-files.ps1')) && fs.existsSync(path.join(__dirname, '../native-service/tests/rollback-service-files.test.ps1')) && fs.existsSync(path.join(__dirname, '../native-service/uninstall-service.bat')) && fs.existsSync(path.join(__dirname, '../native-service/test-native-service.ps1')), 'Native service install, uninstall and Windows smoke-test scripts are packaged');
const installScript = fs.readFileSync(path.join(__dirname, '../native-service/install-service.bat'), 'utf8');
const uninstallScript = fs.readFileSync(path.join(__dirname, '../native-service/uninstall-service.bat'), 'utf8');
const uninstallerHook = fs.readFileSync(path.join(__dirname, '../build/installer.nsh'), 'utf8');
const removeServiceScript = fs.readFileSync(path.join(__dirname, '../native-service/remove-service.ps1'), 'utf8');
const installServiceScript = fs.readFileSync(path.join(__dirname, '../native-service/install-service.ps1'), 'utf8');
const rollbackHelperScript = fs.readFileSync(path.join(__dirname, '../native-service/rollback-service-files.ps1'), 'utf8');
const rollbackTestScript = fs.readFileSync(path.join(__dirname, '../native-service/tests/rollback-service-files.test.ps1'), 'utf8');
ok(installServiceScript.includes('EXPECTED_SOURCE') && installServiceScript.includes('ProgramW6432') && installServiceScript.includes('MarshProtectionService') && installServiceScript.includes('NT AUTHORITY\\LocalService') && installServiceScript.includes('--status') && installServiceScript.includes("$status.version -ne '0.5.11'") && installServiceScript.includes("'binPath='") && installServiceScript.includes("'obj='") && installServiceScript.includes("'start='"), 'Installer service script restricts binaries to Program Files and requires an authenticated 0.5.11 LocalService health check');
ok(installServiceScript.includes('New-MarshServiceFileBackup') && installServiceScript.includes('Restore-MarshServiceFiles') && installServiceScript.includes('serviceWasPresent') && installServiceScript.includes('serviceWasRunning') && installServiceScript.includes('Rollback backup retained') && installServiceScript.includes('$backupReady -or $serviceCreated'), 'Installer backs up existing service files and restores them after failed upgrades');
ok(rollbackHelperScript.includes('Sha256') && rollbackHelperScript.toLowerCase().includes('integrity check failed') && rollbackHelperScript.includes('Get-FileHash') && rollbackTestScript.toLowerCase().includes('tampered rollback backup') && rollbackTestScript.toLowerCase().includes('path traversal filename'), 'PowerShell rollback helper verifies backup hashes and tests tampering and unsafe filenames');
ok(uninstallerHook.includes('customInstall') && uninstallerHook.includes('install-service.ps1') && uninstallerHook.includes('ExecWait') && uninstallerHook.includes('rollback-service-files.ps1') && uninstallerHook.includes('$INSTDIR') && uninstallerHook.includes('resources') && uninstallerHook.includes('native-service'), 'NSIS setup invokes the elevated native service installer after extracting protected resources');

ok(installScript.includes('install-service.ps1') && installScript.includes('%ERRORLEVEL%') && installScript.includes('exit /b %RESULT%'), 'Native service batch installer delegates to PowerShell and propagates the installer exit code');
ok(uninstallScript.includes('EXPECTED_SOURCE=%ProgramFiles%\\MarshAntiVirus\\resources\\native-service') && uninstallScript.includes('remove-service.ps1') && removeServiceScript.includes('ServiceControllerStatus]::Stopped') && removeServiceScript.includes('Remove-Item'), 'Native service removal is restricted to the installed Program Files scripts and waits for a clean stop');
ok(uninstallerHook.includes('customUnInstall') && uninstallerHook.includes('isUpdated') && uninstallerHook.includes('remove-service.ps1') && removeServiceScript.includes('Stop') && removeServiceScript.includes('Remove-Item') && removeServiceScript.toLowerCase().includes('expectedsource') && removeServiceScript.includes('WindowsBuiltInRole]::Administrator'), 'Machine-wide app uninstaller removes the native service on uninstall but preserves it during an app update');
ok(pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/bin/MarshProtectionService.exe') && pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/bin/MarshProtectionClient.exe') && pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/remove-service.ps1') && pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/install-service.ps1') && pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/rollback-service-files.ps1'), 'Electron package includes the service, authenticated client and uninstall cleanup script when Windows build produces the binaries');
ok(pkg.build.nsis.perMachine === true && pkg.build.nsis.allowToChangeInstallationDirectory === false && pkg.build.nsis.include === 'build/installer.nsh', 'Windows installer uses a fixed machine-wide Program Files location and the guarded service cleanup hook');
ok(nativeClient.includes('process.resourcesPath') && nativeClient.includes('MarshProtectionClient.exe'), 'Packaged Electron app can find the client helper in the protected resources directory before service installation');
ok(fs.readFileSync(path.join(__dirname, '../app/index.html'), 'utf8').includes('nativeServiceCard') && uiBridge.includes("call('native-service:status')"), 'Dashboard displays the actual native service connection state');

const mainSourceForStartup = fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8');
ok(/try\s*\{\s*await Q\.init\(/.test(mainSourceForStartup) &&
  mainSourceForStartup.includes('Quarantine unavailable') &&
  mainSourceForStartup.includes("H('quar:status'") &&
  /\}\)\.catch\(error\s*=>\s*\{\s*console\.error\('\[MarshAntiVirus\] Fatal startup error:'/.test(mainSourceForStartup),
  'Quarantine key failures no longer prevent dashboard startup and fatal startup errors are handled');

const releaseUpdateSource = fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8');
ok(releaseUpdateSource.includes("https://marsh-update-hub.mmmmarshy8172.workers.dev/metadata/latest.json") && releaseUpdateSource.includes('async function checkApplicationUpdate()'), 'Desktop release checker queries the configured update-hub metadata endpoint');
ok(releaseUpdateSource.includes('compareVersions(metadata.version, app.getVersion())') && releaseUpdateSource.includes("comparison > 0"), 'Desktop release checker compares published version against the installed app version');
ok(releaseUpdateSource.includes('setTimeout(() => checkApplicationUpdate(), 8000)') && releaseUpdateSource.includes('setInterval(() => checkApplicationUpdate(), 6 * 60 * 60 * 1000)'), 'Desktop release checker runs after startup and repeats periodically');


const attachmentScanMain = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const attachmentScanStart = attachmentScanMain.indexOf("H('attachments:scan'");
const attachmentScanEnd = attachmentScanMain.indexOf("H('vpn:list'", attachmentScanStart);
const attachmentScanHandler = attachmentScanStart >= 0 && attachmentScanEnd > attachmentScanStart
  ? attachmentScanMain.slice(attachmentScanStart, attachmentScanEnd) : '';
ok(attachmentScanHandler.length > 0 && !attachmentScanHandler.includes('volumeInventory') &&
  attachmentScanHandler.includes('incomplete: out.incomplete') &&
  attachmentScanHandler.includes('incompleteFiles: out.incompleteFiles') &&
  attachmentScanHandler.includes('archiveEntriesSkipped: out.archiveEntriesSkipped'),
  'Attachment scanning returns only its own scan results and reports incomplete files and skipped archive entries');

const firewallToolsSource = fs.readFileSync(path.join(__dirname, '../engine/tools.js'), 'utf8');
const firewallStatusStart = firewallToolsSource.indexOf('async function firewallStatus()');
const firewallStatusEnd = firewallToolsSource.indexOf('async function firewallSetLogging(', firewallStatusStart);
const firewallStatusRoutine = firewallStatusStart >= 0 && firewallStatusEnd > firewallStatusStart
  ? firewallToolsSource.slice(firewallStatusStart, firewallStatusEnd) : '';
const firewallMainSource = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const firewallPreloadSource = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8');
const firewallHtmlSource = fs.readFileSync(path.join(__dirname, '../app/index.html'), 'utf8');
const firewallBridgeSource = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(firewallStatusRoutine.includes('Get-NetFirewallProfile') &&
  firewallStatusRoutine.includes('DefaultInboundAction') &&
  firewallStatusRoutine.includes('DefaultOutboundAction') &&
  !/Set-NetFirewallProfile|netsh\\s+advfirewall/.test(firewallStatusRoutine),
  'Firewall assessment reads active Windows profile policies without changing them');
const firewallWriteSource = firewallToolsSource.slice(
  firewallToolsSource.indexOf('async function firewallSetLogging('),
  firewallToolsSource.indexOf('async function netMode(i)', firewallToolsSource.indexOf('async function firewallSetLogging('))
);
ok(firewallWriteSource.includes("const names = { Domain: 'Domain', Private: 'Private', Public: 'Public' }") &&
  firewallWriteSource.includes("typeof logBlocked !== 'boolean'") &&
  firewallWriteSource.includes("typeof logAllowed !== 'boolean'") &&
  firewallWriteSource.includes('await isAdmin()') &&
  firewallWriteSource.includes('Set-NetFirewallProfile') &&
  firewallWriteSource.includes('Get-NetFirewallProfile -PolicyStore ActiveStore') &&
  firewallWriteSource.includes('policy may be managed by Group Policy'),
  'Firewall logging changes are admin-gated, profile-allowlisted, and verified against effective policy');

ok(firewallMainSource.includes("H('fw:status', () => T.firewallStatus())") &&
  firewallPreloadSource.includes("'fw:status'") &&
  firewallHtmlSource.includes('firewallStatusCard') &&
  firewallBridgeSource.includes("call('fw:status')") &&
  firewallBridgeSource.includes('Windows Firewall performs packet filtering'),
  'Firewall profile status is connected through restricted IPC and the UI accurately identifies the Windows packet-filter engine');
ok(firewallMainSource.includes("H('fw:logging', (profile, logBlocked, logAllowed) => T.firewallSetLogging(profile, logBlocked, logAllowed))") &&
  firewallPreloadSource.includes("'fw:logging'") &&
  firewallBridgeSource.includes("call('fw:logging'") &&
  firewallBridgeSource.includes('Log blocked traffic') &&
  firewallBridgeSource.includes('Log allowed traffic') &&
  firewallBridgeSource.includes('Log file: ') &&
  firewallBridgeSource.includes('Max log size: '),
  'Per-profile firewall logging controls are connected through restricted IPC and remain user-triggered');


const dashboardShieldSource = fs.readFileSync(path.join(__dirname, '../app/dashboard.js'), 'utf8');
const bridgeRealtimeSource = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(dashboardShieldSource.includes('Local-volume file monitoring') &&
  dashboardShieldSource.includes('Best-effort user-mode observation') &&
  dashboardShieldSource.includes('Browser and scam protection') &&
  bridgeRealtimeSource.includes("call('realtime:status')") &&
  bridgeRealtimeSource.includes('events dropped') &&
  bridgeRealtimeSource.includes('Not pre-execution protection'),
  'Protection UI reports live real-time coverage and does not describe user-mode watchers as pre-execution interception');

const browserOwnershipMain = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const browserExtensionSource = fs.readFileSync(path.join(__dirname, '../browser-extension/blocked.js'), 'utf8');
ok(dashboardShieldSource.includes('Extension-managed') &&
  dashboardShieldSource.includes('Runs entirely through the Marsh Web Protection Chrome/Edge extension') &&
  bridgeRealtimeSource.includes("s[4] === 'extension'") &&
  browserOwnershipMain.includes('Legacy browser blocklist removed') &&
  !browserOwnershipMain.includes("T.webSet(on, path.join(ud, 'blocklist.txt')") &&
  !browserOwnershipMain.includes("T.webSet(true, path.join(ud, 'blocklist.txt')"),
  'Browser and scam protection is managed by the extension; the desktop app only migrates old marked hosts entries');
ok(browserExtensionSource.includes("method: 'POST'") &&
  browserExtensionSource.includes('response.status === 405') &&
  browserExtensionSource.includes('Allowed methods:') &&
  browserExtensionSource.includes('console.warn'),
  'Browser block-page AI insight uses POST and reports an outdated Worker method response clearly');


const firewallBridgeUi = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
const firewallHtmlUi = fs.readFileSync(path.join(__dirname, '../app/index.html'), 'utf8');
ok(firewallBridgeUi.includes("$('#rules')?.closest('.card')") &&
  firewallBridgeUi.includes("appRulesHeading?.after(Object.assign(btn('Block an app…'") &&
  firewallHtmlUi.indexOf('firewallStatusCard') < firewallHtmlUi.indexOf('id="rules"'),
  'Firewall profile status and app-rule controls remain in their separate cards');


const toolGridSource = fs.readFileSync(path.join(__dirname, '../app/dashboard.js'), 'utf8');
ok(!toolGridSource.includes('Password vault') && !toolGridSource.includes('Store logins in an encrypted local vault'),
  'Excluded password-manager feature is not advertised in the tools grid');


const ransomwareMainSource = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
ok(ransomwareMainSource.includes("['Documents', 'Pictures', 'Desktop', 'Downloads', 'Music', 'Videos']") &&
  ransomwareMainSource.includes("m => evt('threat', 'Possible ransomware activity'") &&
  ransomwareMainSource.includes("'Ransomware monitor coverage reduced'"),
  'Ransomware decoys cover common user data folders, alert on tampering, and report watcher coverage loss separately');

const ransomwareStatusMain = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const ransomwareStatusPreload = fs.readFileSync(path.join(__dirname, '../preload.js'), 'utf8');
const ransomwareStatusBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(ransomwareStatusMain.includes("H('ransom:status', () => stopRansom.status") &&
  ransomwareStatusPreload.includes("'ransom:status'") &&
  ransomwareStatusBridge.includes("call('ransom:status')") &&
  ransomwareStatusBridge.includes('canary folder watcher(s) active'),
  'Ransomware monitor reports active canary watchers and failures through restricted IPC and the Protection UI');


const realtimeWatcherSource = fs.readFileSync(path.join(__dirname, '../engine/realtime.js'), 'utf8');
ok(realtimeWatcherSource.includes("watcher.on('close'") &&
  realtimeWatcherSource.includes("state.error = state.error || 'Watcher closed unexpectedly'") &&
  realtimeWatcherSource.includes('state.watcher = null'),
  'Unexpectedly closed volume watchers are removed from live coverage status');

const fullScanSource = fs.readFileSync(path.join(__dirname, '../main.js'), 'utf8');
const scanUiSource = fs.readFileSync(path.join(__dirname, '../app/index.html'), 'utf8');
ok(fullScanSource.includes("sc.discoverVolumes({ includeRemovable: true })") &&
  fullScanSource.includes("roots = volumeInventory.volumes.map(volume => volume.root)") &&
  scanUiSource.includes('Scans discovered fixed and removable local drives'),
  'Full Scan enumerates fixed and removable local drives and the Scan UI describes that scope');
const quickRoots = scanner.quickRoots();
const expectedQuickRoots = [
  path.join(os.homedir(), 'Downloads'),
  path.join(os.homedir(), 'Desktop'),
  path.join(os.homedir(), 'Documents'),
  os.tmpdir()
].map(value => path.resolve(value).toLowerCase());
ok(expectedQuickRoots.every(root => quickRoots.map(value => path.resolve(value).toLowerCase()).includes(root)),
  'Quick Scan includes common user folders and the system temporary directory');

const liveMonitorBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(/setInterval\(\(\) => \{ refreshRealtimeDetails\(\); refreshRansomDetails\(\); \}, 5000\)/.test(liveMonitorBridge),
  'Protection UI refreshes live file and ransomware watcher status without waiting for user activity');

const contentScriptSource = fs.readFileSync(path.join(__dirname, '../browser-extension/content.js'), 'utf8');
ok(contentScriptSource.includes('characterData: true') && contentScriptSource.includes("record.type === 'characterData'"),
  'Browser page inspection reschedules when existing text nodes change');

const browserBackgroundSource = fs.readFileSync(path.join(__dirname, '../browser-extension/background.js'), 'utf8');
ok(contentScriptSource.includes('scanRunning') &&
  contentScriptSource.includes('scanPending') &&
  contentScriptSource.includes('setTimeout(runScan, 750)') &&
  contentScriptSource.includes("dismissedSignature = signature") &&
  contentScriptSource.includes('externalScriptCache.clear()'),
  'Live browser inspection coalesces page mutations, avoids overlapping scans, and resumes inspection after a dismissed warning');
ok(contentScriptSource.includes("'href'") &&
  contentScriptSource.includes("'action'") &&
  contentScriptSource.includes("'autocomplete'") &&
  contentScriptSource.includes("'sandbox'") &&
  contentScriptSource.includes("message.type !== 'marsh-page-navigation'") &&
  browserBackgroundSource.includes('chrome.webNavigation.onHistoryStateUpdated') &&
  browserBackgroundSource.includes("type: 'marsh-page-navigation'"),
  'Live browser inspection rechecks link/form/script/frame changes and single-page-app route transitions');

ok(!contentScriptSource.includes('GROQ') &&
  !contentScriptSource.includes('ASSESSMENT_URL') &&
  contentScriptSource.includes('const page = snapshot()') &&
  contentScriptSource.includes('MarshPageInspector.analyze(page)'),
  'Live page snapshots are analyzed locally in the extension and are not sent to the hostname-only AI service');

const boundedPageTextSource = fs.readFileSync(path.join(__dirname, '../browser-extension/content.js'), 'utf8');
ok(boundedPageTextSource.includes('document.createTreeWalker') &&
  boundedPageTextSource.includes('MAX_PAGE_TEXT_CHARS = 100000') &&
  boundedPageTextSource.includes('MAX_PAGE_TEXT_NODES = 10000') &&
  boundedPageTextSource.includes('readPageText()') &&
  !boundedPageTextSource.includes('document.body && document.body.innerText'),
  'Browser page text collection is bounded by character and text-node counts');
ok(!boundedPageTextSource.includes('.innerText') && boundedPageTextSource.includes('function readLinkLabel(link)') &&
  boundedPageTextSource.includes('visited < 100') && boundedPageTextSource.includes("slice(0, 2048)"),
  'Browser link labels and URLs are collected with per-link bounds rather than unbounded innerText reads');
ok(!boundedPageTextSource.includes('input.value'),
  'Browser inspection does not read values typed into form fields');

const browserFetchBackground = fs.readFileSync(path.join(__dirname, '../browser-extension/background.js'), 'utf8');
const browserFetchPolicy = fs.readFileSync(path.join(__dirname, '../browser-extension/script-policy.js'), 'utf8');
ok(browserFetchBackground.includes('createRateLimiter(20, 60 * 1000)') &&
  browserFetchBackground.includes('createRateLimiter(120, 60 * 1000)') &&
  browserFetchBackground.includes('MAX_CONCURRENT_SCRIPT_FETCHES = 8') &&
  browserFetchBackground.includes('activeScriptFetches++') &&
  browserFetchBackground.includes('activeScriptFetches - 1') &&
  browserFetchPolicy.includes('function createRateLimiter'),
  'External script retrieval is rate-limited per tab, globally, and by concurrent request count');

const currentInstallDocs = fs.readFileSync(path.join(__dirname, '../README.md'), 'utf8');
const currentBridgeDocs = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(currentInstallDocs.includes('MarshAntiVirus-Web-Protection-0.5.11.zip') &&
  currentBridgeDocs.includes('The 0.5.11 installer attempts to install it automatically.') &&
  !currentBridgeDocs.includes('The 0.5.7 installer attempts to install it automatically.'),
  'Current installer and extension guidance uses the actual 0.5.11 package version');

const monitorHealthBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(monitorHealthBridge.includes('const realtimeIssue = realtimeEnabled &&') &&
  monitorHealthBridge.includes('rtCoverage < rtVolumes.length') &&
  monitorHealthBridge.includes('const ransomwareIssue = ransomEnabled &&') &&
  monitorHealthBridge.includes('ransomWatching < ransomCanaries') &&
  monitorHealthBridge.includes("$('#heroTitle').textContent = attention ? 'Protection needs attention'"),
  'Protection hero reports attention when real-time or ransomware watcher coverage is missing or degraded');

const shieldToggleBridge = fs.readFileSync(path.join(__dirname, '../app/bridge.js'), 'utf8');
ok(shieldToggleBridge.includes("await call('shield:set', id, v);") && shieldToggleBridge.includes('s[3] = v ? 1 : 0;') &&
  shieldToggleBridge.includes("if (id === 'realtime') await refreshRealtimeDetails();") &&
  shieldToggleBridge.includes("if (id === 'ransom') await refreshRansomDetails();") &&
  shieldToggleBridge.includes('window.health();'),
  'Successful protection toggles update cached shield state and refresh the protection summary');

ok(shieldToggleBridge.includes('health(); refresh(); refreshRealtimeDetails(); refreshRansomDetails();'),
  'Protection dashboard reads real-time and ransomware watcher status immediately at startup');

ok(boundedPageTextSource.includes("slice(0, MAX_PAGE_TEXT_CHARS - length).replace(/\\s+/g, ' ').trim()") &&
  boundedPageTextSource.includes("slice(0, 300 - length).replace(/\\s+/g, ' ').trim()") &&
  boundedPageTextSource.includes("String(element.getAttribute('src') || '').slice(0, 2048)") &&
  boundedPageTextSource.includes("String(form.getAttribute('action') || location.href).slice(0, 2048)") &&
  boundedPageTextSource.includes("String(frame.getAttribute('src') || '').slice(0, 2048)"),
  'Page text nodes and script/form/frame URL metadata are truncated before analysis');

console.log(`\n${passed} checks passed`);
})().catch(error => { console.error('FAIL', error); process.exit(1); });
