'use strict';

// Read-only normalization of Windows security posture evidence.
// Missing evidence is always unknown; no setting is inferred from an unrelated control.
function booleanState(value) {
  if (value === true || value === 1 || String(value).toLowerCase() === 'true' || String(value) === '1') return 'enabled';
  if (value === false || value === 0 || String(value).toLowerCase() === 'false' || String(value) === '0') return 'disabled';
  return 'unknown';
}

function numberList(value) {
  const rows = Array.isArray(value) ? value : value === null || value === undefined ? [] : [value];
  return rows.map(Number).filter(Number.isFinite);
}

function enumState(value, mapping) {
  if (value === null || value === undefined || value === '') return 'unknown';
  const n = Number(value);
  return Number.isInteger(n) && Object.hasOwn(mapping, n) ? mapping[n] : 'unknown';
}

function serviceState(id, configured, running, known, auditId = null) {
  if (running.includes(id)) return 'running';
  if (auditId !== null && running.includes(auditId)) return 'audit';
  if (configured.includes(id)) return 'configured-not-running';
  if (auditId !== null && configured.includes(auditId)) return 'audit-configured-not-running';
  return known ? 'not-configured' : 'unknown';
}

function normalizeAsrRules(value) {
  if (!Array.isArray(value)) return { state: 'unknown', rules: [], counts: null };
  const rules = value.filter(item => item && typeof item === 'object')
    .map(item => {
      const id = String(item.id || '').toLowerCase();
      const action = Number(item.action);
      if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id) || ![0, 1, 2, 5, 6].includes(action)) return null;
      return { id, action: ({ 0: 'disabled', 1: 'block', 2: 'audit', 5: 'not-configured', 6: 'warn' })[action] };
    }).filter(Boolean).slice(0, 256);
  const counts = { block: 0, audit: 0, warn: 0, disabled: 0, notConfigured: 0 };
  for (const rule of rules) {
    if (rule.action === 'not-configured') counts.notConfigured++;
    else counts[rule.action]++;
  }
  return { state: 'reported', rules, counts };
}

function normalize(raw = {}) {
  const configured = numberList(raw.securityServicesConfigured);
  const running = numberList(raw.securityServicesRunning);
  const servicesKnown = raw.securityServicesConfigured !== null && raw.securityServicesConfigured !== undefined &&
    raw.securityServicesRunning !== null && raw.securityServicesRunning !== undefined;
  const defender = raw.defender && typeof raw.defender === 'object' ? raw.defender : {};
  const asr = normalizeAsrRules(defender.asrRules);

  return {
    assessedAt: new Date().toISOString(),
    operatingSystem: {
      caption: typeof raw.osCaption === 'string' ? raw.osCaption.slice(0, 160) : null,
      version: typeof raw.osVersion === 'string' ? raw.osVersion.slice(0, 40) : null,
      build: typeof raw.osBuild === 'string' ? raw.osBuild.slice(0, 40) : null
    },
    secureBoot: booleanState(raw.secureBoot),
    tpm: {
      present: booleanState(raw.tpmPresent),
      ready: booleanState(raw.tpmReady)
    },
    vbs: enumState(raw.vbsStatus, { 0: 'disabled', 1: 'configured-not-running', 2: 'running' }),
    credentialGuard: serviceState(1, configured, running, servicesKnown),
    hvci: serviceState(2, configured, running, servicesKnown),
    secureLaunch: serviceState(3, configured, running, servicesKnown),
    smmFirmwareMeasurement: serviceState(4, configured, running, servicesKnown),
    kernelStackProtection: serviceState(5, configured, running, servicesKnown, 6),
    hypervisorEnforcedPagingTranslation: serviceState(7, configured, running, servicesKnown),
    // This is a separate Windows policy signal. Do not infer it from HVCI.
    vulnerableDriverBlocklist: booleanState(raw.vulnerableDriverBlocklist),
    controlledFolderAccess: enumState(raw.controlledFolderAccess, {
      0: 'disabled',
      1: 'enabled',
      2: 'audit',
      3: 'block-disk-modification-only',
      4: 'audit-disk-modification-only'
    }),
    defender: {
      service: booleanState(defender.serviceEnabled),
      antivirus: booleanState(defender.antivirusEnabled),
      realtime: booleanState(defender.realTimeProtectionEnabled),
      behaviorMonitoring: booleanState(defender.behaviorMonitoringEnabled),
      ioav: booleanState(defender.ioavProtectionEnabled),
      networkProtection: enumState(defender.networkProtection, { 0: 'disabled', 1: 'enabled', 2: 'audit' }),
      puaProtection: enumState(defender.puaProtection, { 0: 'disabled', 1: 'enabled' }),
      cloudProtection: enumState(defender.cloudProtectionLevel, { 0: 'disabled', 1: 'basic', 2: 'advanced' }),
      tamperProtection: booleanState(defender.tamperProtected),
      asr
    },
    marsh: {
      minifilter: 'not-included-in-this-build',
      elam: 'not-installed',
      ppl: 'not-registered'
    },
    limitations: [
      'This is a read-only snapshot of Windows-reported configuration, not proof that the system is malware-free.',
      'Windows-reported settings can be incomplete or untrustworthy after a kernel or firmware compromise.',
      'Marsh does not yet include a kernel minifilter, ELAM driver, or PPL anti-malware service.'
    ]
  };
}

module.exports = { normalize, booleanState, numberList, normalizeAsrRules, serviceState };
