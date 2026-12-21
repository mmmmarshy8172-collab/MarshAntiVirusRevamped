'use strict';

const siteLabel = document.getElementById('blocked-site');
const backButton = document.getElementById('back');

function getBlockedSite() {
  // Chromium normally carries the original page as the redirect referrer.
  // Never display arbitrary URL paths, query strings, or credentials.
  try {
    const referrer = document.referrer;
    if (referrer) {
      const parsed = new URL(referrer);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.hostname;
      }
    }
  } catch { /* Use the safe fallback below. */ }

  return 'Blocked website (address unavailable)';
}

siteLabel.textContent = getBlockedSite();

backButton.addEventListener('click', () => {
  if (history.length > 1) {
    history.back();
  } else {
    backButton.disabled = true;
    backButton.textContent = 'No previous page to return to';
  }
});
