'use strict';

// Driver inventory and triage policy. This module is deliberately read-only:
// no driver is stopped, disabled, deleted, quarantined, or prevented from loading.
const MAX_DRIVER_RECORDS = 512;
const MAX_TEXT = 512;

function text(value, limit = MAX_TEXT) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, limit);
}

function stringList(value, limit = 8) {
  const rows = Array.isArray(value) ? value : value === null || value === undefined || value === '' ? [] : [value];
  const seen = new Set();
  const result = [];
  for (const item of rows) {
    const normalized = text(item, 256);
    if (!normalized || seen.has(normalized.toLowerCase())) continue;
    seen.add(normalized.toLowerCase());
    result.push(normalized);
    if (result.length >= limit) break;
  }
  return result;
}

function windowsDriverPath(value) {
  const raw = text(value, 4096).replace(/^"|"$/g, '').trim();
  // Driver inventory accepts local drive paths only. Device/UNC paths are
  // intentionally not resolved or followed by this read-only audit.
  if (!/^[a-z]:\\/i.test(raw) || /^\\\\/i.test(raw) || !/\.sys$/i.test(raw)) return '';
  const normalized = require('path').win32.normalize(raw);
  return /^[a-z]:\\/i.test(normalized) && /\.sys$/i.test(normalized) ? normalized : '';
}

function normalizeInventory(input, options = {}) {
  const rows = Array.isArray(input) ? input : input ? [input] : [];
  const limit = Number.isInteger(options.limit) ? Math.max(1, Math.min(MAX_DRIVER_RECORDS, options.limit)) : MAX_DRIVER_RECORDS;
  const map = new Map();
  let rejected = 0;
  let truncated = false;
  for (let index = 0; index < rows.length; index++) {
    const raw = rows[index];
    if (!raw || typeof raw !== 'object') { rejected++; continue; }
    const name = text(raw.name || raw.Name, 256);
    const path = windowsDriverPath(raw.path || raw.PathName || raw.driverPath);
    const key = path ? path.toLowerCase() : 'service:' + name.toLowerCase();
    if ((!name && !path) || map.has(key)) { rejected++; continue; }
    map.set(key, {
      name: name || path.split('\\').pop(),
      displayName: text(raw.displayName || raw.DisplayName || name, 256),
      path,
      state: text(raw.state || raw.State, 40) || 'Unknown',
      startMode: text(raw.startMode || raw.StartMode, 40) || 'Unknown',
      serviceType: text(raw.serviceType || raw.ServiceType, 80),
      provider: text(raw.provider || raw.DriverProviderName || raw.Manufacturer, 256),
      providers: stringList(raw.providers || raw.provider || raw.DriverProviderName || raw.Manufacturer),
      signer: text(raw.signer || raw.Signer, 512),
      signers: stringList(raw.signers || raw.signer || raw.Signer, 8),
      metadataAmbiguous: raw.metadataAmbiguous === true ||
        stringList(raw.providers || raw.provider || raw.DriverProviderName || raw.Manufacturer).length > 1 ||
        stringList(raw.signers || raw.signer || raw.Signer, 8).length > 1,
      version: text(raw.version || raw.DriverVersion, 80),
      driverDate: text(raw.driverDate || raw.DriverDate, 80),
      infName: text(raw.infName || raw.InfName, 128),
      pnpReportedSigned: typeof (raw.pnpReportedSigned ?? raw.IsSigned) === 'boolean'
        ? (raw.pnpReportedSigned ?? raw.IsSigned) : null,
      deviceInstances: Number.isFinite(Number(raw.deviceInstances)) ? Math.max(0, Math.min(10000, Number(raw.deviceInstances))) : 0,
      inventorySource: 'Windows system-driver inventory'
    });
    if (map.size >= limit && index < rows.length - 1) { truncated = true; break; }
  }
  const items = [...map.values()];
  return { items, totalReported: rows.length, returned: items.length, rejected, truncated };
}

function assess(driver, scan) {
  const fileInspected = !!(scan && typeof scan === 'object');
  const signatureStatus = text(scan?.authenticode?.status, 80) || 'Unavailable';
  const hashMatch = !!scan?.signatureMatch;
  const hashComplete = !!(scan?.sha256 && /^[a-f0-9]{64}$/i.test(scan.sha256) && scan.hashSkipped !== true);
  const heuristicScore = Number.isFinite(Number(scan?.score)) ? Math.max(0, Math.min(100, Number(scan.score))) : 0;
  const structuralReview = !!(scan?.pe && scan.pe.valid === false);
  let classification;
  let explanation;
  if (!fileInspected) {
    classification = 'not-assessed';
    explanation = 'The driver file could not be inspected. No conclusion is drawn.';
  } else if (hashMatch) {
    classification = 'known-malware-hash-match';
    explanation = 'The file hash matches a malware entry in the currently installed signed definitions. Review urgently; Marsh did not change the driver.';
  } else if (heuristicScore >= 40) {
    classification = 'heuristic-review';
    explanation = 'Static indicators require review. These indicators are not proof of malware and do not trigger driver enforcement.';
  } else if (!hashComplete) {
    classification = 'incomplete-inspection';
    explanation = 'The complete file hash could not be verified within the scan limits. This is an incomplete result, not a malware verdict.';
  } else if (structuralReview) {
    classification = 'structure-review';
    explanation = 'The bounded PE parser could not validate the driver image structure. This requires review and is not by itself proof of malware.';
  } else if (signatureStatus !== 'Valid') {
    classification = 'signature-review';
    explanation = 'Windows signature verification did not establish a valid signature. This alone does not mean the driver is malicious.';
  } else if (heuristicScore > 0) {
    classification = 'low-confidence-indicators';
    explanation = 'Some low-confidence static indicators were recorded below the review threshold. No driver enforcement was performed.';
  } else {
    classification = 'no-known-indicators';
    explanation = 'The full file hash and bounded PE inspection completed, no configured hash or heuristic detection was found, and Windows reports a valid signature. This is not a guarantee that the driver is safe.';
  }
  return {
    ...driver,
    inspected: fileInspected,
    hashComplete,
    hashSkipped: !!scan?.hashSkipped,
    peValid: typeof scan?.pe?.valid === 'boolean' ? scan.pe.valid : null,
    size: Number.isFinite(Number(scan?.size)) ? Number(scan.size) : null,
    sha256: text(scan?.sha256, 64),
    signatureStatus,
    signerSubject: text(scan?.authenticode?.subject, 512),
    signatureMethod: text(scan?.authenticode?.verificationMethod, 120),
    providers: stringList(driver.providers || driver.provider),
    signers: stringList(driver.signers || driver.signer, 8),
    metadataAmbiguous: !!driver.metadataAmbiguous,
    marshPublisherAllowlisted: !!scan?.authenticode?.trusted,
    score: heuristicScore,
    reasons: Array.isArray(scan?.reasons) ? scan.reasons.filter(x => typeof x === 'string').slice(0, 12).map(x => text(x, 400)) : [],
    classification,
    explanation,
    enforcement: 'read-only',
    blocked: false,
    quarantined: false,
    stopped: false
  };
}

function summarize(items, totalReported = items.length, truncated = false) {
  const list = Array.isArray(items) ? items : [];
  const counts = {
    inspected: list.filter(x => x.inspected).length,
    notAssessed: list.filter(x => !x.inspected).length,
    knownMalwareHashMatches: list.filter(x => x.classification === 'known-malware-hash-match').length,
    heuristicReviews: list.filter(x => x.classification === 'heuristic-review').length,
    signatureReviews: list.filter(x => x.classification === 'signature-review').length,
    incompleteInspections: list.filter(x => x.classification === 'incomplete-inspection').length,
    structureReviews: list.filter(x => x.classification === 'structure-review').length,
    lowConfidenceIndicators: list.filter(x => x.classification === 'low-confidence-indicators').length,
    noKnownIndicators: list.filter(x => x.classification === 'no-known-indicators').length
  };
  return {
    totalReported: Number.isFinite(totalReported) ? totalReported : list.length,
    returned: list.length,
    truncated: !!truncated,
    counts,
    enforcement: 'read-only; no driver was blocked, stopped, disabled, changed, or quarantined'
  };
}

function sortForReview(items) {
  const rank = {
    'known-malware-hash-match': 0,
    'heuristic-review': 1,
    'signature-review': 2,
    'not-assessed': 3,
    'no-known-indicators': 4
  };
  return [...(Array.isArray(items) ? items : [])].sort((a, b) =>
    (rank[a.classification] ?? 9) - (rank[b.classification] ?? 9) ||
    String(a.displayName || a.name).localeCompare(String(b.displayName || b.name))
  );
}

module.exports = { MAX_DRIVER_RECORDS, windowsDriverPath, normalizeInventory, assess, summarize, sortForReview };
