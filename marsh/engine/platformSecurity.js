'use strict';

// Read-only normalization of Windows security posture evidence.
// This module never changes Windows policy and never equates unknown with enabled.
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

function normalize(raw = {}) {
  const configured = numberList(raw.hvciConfigured);
  const running = numberList(raw.hvciRunning);
  const hvciKnown = raw.hvciConfigured !== null && raw.hvciConfigured !== undefined &&
    raw.hvciRunning !== null && raw.hvciRunning !== undefined;
  const defender = raw.defender && typeof raw.defender === 'object' ? raw.defender : {};

  let hvci = 'unknown';
  if (running.includes(2)) hvci = 'running';
  else if (configured.includes(2)) hvci = 'configured-not-running';
  else if (hvciKnown) hvci = 'not-configured';

  let driverBlocklist = booleanState(raw.vulnerableDriverBlocklist);
  if (driverBlocklist === 'unknown' && running.includes(2)) driverBlocklist = 'enabled-by-hvci';

  let kernelStackProtection = 'unknown';
  if (running.includes(5)) kernelStackProtection = 'running';
  else if (running.includes(6)) kernelStackProtection = 'audit';
  else if (hvciKnown) kernelStackProtection = 'not-reported-running';

  return {
    assessedAt: new Date().toISOString(),
    secureBoot: booleanState(raw.secureBoot),
    tpm: {
      present: booleanState(raw.tpmPresent),
      ready: booleanState(raw.tpmReady)
    },
    vbs: enumState(raw.vbsStatus, { 0: 'disabled', 1: 'configured-not-running', 2: 'running' }),
    hvci,
    kernelStackProtection,
    secureLaunch: running.includes(3) ? 'running' : (hvciKnown ? 'not-reported-running' : 'unknown'),
    smmFirmwareMeasurement: running.includes(4) ? 'running' : (hvciKnown ? 'not-reported-running' : 'unknown'),
    vulnerableDriverBlocklist: driverBlocklist,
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
      tamperProtection: booleanState(defender.tamperProtected)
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

module.exports = { normalize, booleanState, numberList };
