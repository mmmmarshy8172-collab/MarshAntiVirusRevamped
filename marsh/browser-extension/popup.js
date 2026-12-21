'use strict';
const DEFAULT_SIGNED_FEED_URL = 'https://muddy-unit-9c45.mmmmarshy8172.workers.dev/';
const $ = id => document.getElementById(id);
$('version').textContent = `v${chrome.runtime.getManifest().version}`;
function render(status) {
  $('domains').textContent = Number(status.rules || 0).toLocaleString();
  $('navigationRules').textContent = Number(status.navigationRules || 0).toLocaleString();
  $('sequence').textContent = status.sequence == null ? '—' : Number(status.sequence).toLocaleString();
  $('updated').textContent = status.updatedAt ? new Date(status.updatedAt).toLocaleString() : 'Not yet updated';
  const count = Number(status.rules || 0);
  const navigationCount = Number(status.navigationRules || 0);
  $('state').textContent = status.siteAccess === false
    ? 'Website access is restricted. Allow Marsh Web Protection on all HTTP and HTTPS sites to enable blocking and the Marsh warning page.'
    : status.ok
    ? (count > 0 && navigationCount > 0
      ? `Signed browser blocking is active (${count.toLocaleString()} rules; ${navigationCount.toLocaleString()} cover top-level navigation).`
      : count > 0
        ? 'Warning: blocking rules are loaded, but none cover top-level navigation.'
        : 'Definitions verified, but the bundle contains no blocked domains.')
    : `Protection update issue: ${status.error || 'No verified rules are loaded.'}`;
  $('state').style.color = status.siteAccess !== false && status.ok && count > 0 && navigationCount > 0 ? '#84e6b8' : '#ffd36e';
  $('url').value = status.bundleUrl || DEFAULT_SIGNED_FEED_URL;
}
chrome.runtime.sendMessage({ type: 'status' }).then(render).catch(error => render({ ok: false, error: error.message }));
$('save').addEventListener('click', async () => {
  $('save').disabled = true;
  try {
    const url = $('url').value.trim();
    let parsed;
    try { parsed = new URL(url); } catch { throw new Error('Enter a valid HTTPS definitions URL.'); }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.href.length > 2048) throw new Error('Use an HTTPS URL without embedded credentials.');
    // Optional host permission must be requested directly from this user gesture.
    const granted = await chrome.permissions.request({ origins: [parsed.origin + '/*'] });
    if (!granted) throw new Error('Host access was not granted.');
    const result = await chrome.runtime.sendMessage({ type: 'set-url', url: parsed.href });
    if (!result.ok) throw new Error(result.error || 'Could not save the signed URL.');
    if (result.status) render(result.status);
    else {
      $('state').textContent = 'Signed definitions URL saved, but the update status is unavailable.';
      $('state').style.color = '#ffd36e';
    }
  } catch (error) { $('state').textContent = error.message; $('state').style.color = '#ffd36e'; }
  finally { $('save').disabled = false; }
});
$('refresh').addEventListener('click', async () => {
  $('refresh').disabled = true;
  $('state').textContent = 'Verifying signed definitions…';
  try { render(await chrome.runtime.sendMessage({ type: 'refresh' })); }
  catch (error) { render({ ok: false, error: error.message }); }
  finally { $('refresh').disabled = false; }
});
