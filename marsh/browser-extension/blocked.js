'use strict';

const siteLabel = document.getElementById('blocked-site');
const backButton = document.getElementById('back');
const aiStatus = document.getElementById('ai-status');
const aiCategory = document.getElementById('ai-category');
const aiSummary = document.getElementById('ai-summary');
const aiIndicators = document.getElementById('ai-indicators');
const ASSESSMENT_URL = 'https://marsh-update-hub.mmmmarshy8172.workers.dev/ai/site-assessment';

async function getBlockedSite() {
  // Ask the service worker for the URL captured before the DNR redirect.
  // This is more reliable than document.referrer, which is commonly empty
  // on extension redirect pages.
  try {
    const tab = await chrome.tabs.getCurrent();
    if (tab && Number.isInteger(tab.id)) {
      const result = await chrome.runtime.sendMessage({ type: 'get-blocked-host', tabId: tab.id });
      if (result && typeof result.hostname === 'string' && result.hostname) return result;
    }
  } catch { /* Fall back to referrer for browsers without the tab context. */ }
  try {
    const referrer = document.referrer;
    if (referrer) {
      const parsed = new URL(referrer);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.hostname.toLowerCase();
    }
  } catch { /* No usable source was provided. */ }
  return { hostname: '', source: '' };
}

function titleFor(category) {
  return ({
    phishing: 'Possible phishing',
    malware: 'Possible malware site',
    scam: 'Possible scam',
    suspicious: 'Suspicious domain',
    likely_legitimate: 'No clear warning from domain name',
    unknown: 'Not enough information'
  })[category] || 'Not enough information';
}

async function assess(hostname, localBlock = false) {
  if (!hostname) {
    aiStatus.textContent = 'NOT AVAILABLE';
    aiCategory.textContent = 'Website address unavailable';
    aiSummary.textContent = 'Your browser did not provide the original website address, so Marsh could not request an AI assessment.';
    return;
  }
  aiStatus.textContent = 'ANALYZING DOMAIN';
  aiCategory.textContent = 'Checking domain signals…';
  aiSummary.textContent = 'Marsh AI is reviewing the hostname only. It does not visit or scan the website.';
  try {
    const response = await fetch(ASSESSMENT_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostname }),
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(15000)
    });
    const responseText = await response.text();
    let result = {};
    try {
      result = responseText ? JSON.parse(responseText) : {};
    } catch {
      result = {};
    }

    if (response.status === 405) {
      const allowed = response.headers.get('allow') || 'not provided';
      throw new Error('The AI Worker rejected the assessment request with HTTP 405. Allowed methods: ' + allowed + '. The deployed marsh-update-hub Worker may be out of date; deploy the current cloudflare-update-hub Worker source.');
    }
    if (!response.ok || !result.ok) {
      throw new Error(result.error || ('Assessment service returned HTTP ' + response.status + '.'));
    }
    aiStatus.textContent = 'AI DOMAIN INSIGHT';
    aiCategory.textContent = titleFor(result.category);
    aiSummary.textContent = result.summary;
    aiIndicators.replaceChildren();
    for (const item of result.indicators || []) {
      const li = document.createElement('li');
      li.textContent = item;
      aiIndicators.appendChild(li);
    }
    const confidence = String(result.confidence || 'low');
    const note = document.createElement('p');
    note.className = 'ai-confidence';
    note.textContent = 'Confidence: ' + confidence + ' · Domain name only';
    aiIndicators.appendChild(note);
  } catch (error) {
    console.warn('[Marsh Web Protection] AI site assessment failed:', error);
    aiStatus.textContent = 'AI UNAVAILABLE';
    aiCategory.textContent = 'Marsh protection is still active';
    const fallback = localBlock
      ? 'The optional AI explanation is unavailable. Marsh’s independent local code-review block remains in effect.'
      : 'The AI explanation could not be loaded. This does not change the block: the website remains blocked by Marsh’s signed protection list.';
    aiSummary.textContent = error && error.message ? error.message : fallback;
  }
}

getBlockedSite().then(blockInfo => {
  const blockedHost = typeof blockInfo === 'string' ? blockInfo : String(blockInfo.hostname || '');
  siteLabel.textContent = blockedHost || 'Blocked website (address unavailable)';
  if (blockInfo && blockInfo.source === 'local-code-review') {
    const subtitle = document.querySelector('.subtitle');
    const detail = document.getElementById('block-detail');
    if (subtitle) subtitle.textContent = 'Marsh independently blocked this page after local code and page-structure inspection.';
    if (detail) {
      const findings = Array.isArray(blockInfo.findings) ? blockInfo.findings.slice(0, 5).join(' ') : '';
      detail.textContent = 'Local inspection score: ' + Number(blockInfo.score || 0) + '/100. ' + findings + ' This is a heuristic security decision, not proof that every page element is malicious.';
    }
    const localNote = document.createElement('p');
    localNote.className = 'ai-confidence';
    localNote.textContent = 'Block source: local code review. AI insight is optional, hostname-only, and does not control this block.';
    aiIndicators.replaceChildren(localNote);
  } else {
    const detail = document.querySelector('.detail p');
    if (detail) detail.textContent = 'This domain matched Marsh’s verified threat-protection list. The connection was blocked to help keep your device and information safe.';
  }
  assess(blockedHost, Boolean(blockInfo && blockInfo.source === 'local-code-review'));
}).catch(() => {
  siteLabel.textContent = 'Blocked website (address unavailable)';
  assess('');
});

backButton.addEventListener('click', () => {
  if (history.length > 1) history.back();
  else {
    backButton.disabled = true;
    backButton.textContent = 'No previous page to return to';
  }
});
