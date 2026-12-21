'use strict';

const siteLabel = document.getElementById('blocked-site');
const backButton = document.getElementById('back');
const aiStatus = document.getElementById('ai-status');
const aiCategory = document.getElementById('ai-category');
const aiSummary = document.getElementById('ai-summary');
const aiIndicators = document.getElementById('ai-indicators');
const ASSESSMENT_URL = 'https://marsh-update-hub.mmmmarshy8172.workers.dev/ai/site-assessment';

function getBlockedSite() {
  try {
    const referrer = document.referrer;
    if (referrer) {
      const parsed = new URL(referrer);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.hostname.toLowerCase();
    }
  } catch { /* Use safe fallback. */ }
  return '';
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

async function assess(hostname) {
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
    const result = await response.json();
    if (!response.ok || !result.ok) throw new Error(result.error || 'Assessment unavailable');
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
  } catch {
    aiStatus.textContent = 'AI UNAVAILABLE';
    aiCategory.textContent = 'Marsh protection is still active';
    aiSummary.textContent = 'The AI explanation could not be loaded. This does not change the block: the website remains blocked by Marsh’s signed protection list.';
  }
}

const blockedHost = getBlockedSite();
siteLabel.textContent = blockedHost || 'Blocked website (address unavailable)';
assess(blockedHost);

backButton.addEventListener('click', () => {
  if (history.length > 1) history.back();
  else {
    backButton.disabled = true;
    backButton.textContent = 'No previous page to return to';
  }
});
