/* Connects the glass UI to the trusted Electron main-process engine. */
(() => {
if (!window.marsh || typeof window.marsh.invoke !== 'function') {
  console.error('[MarshAntiVirus] Secure preload bridge is unavailable; dashboard actions are disabled.');
  const summary = document.getElementById('heroSub');
  if (summary) summary.textContent = 'The secure application bridge did not initialize. Close and reopen MarshAntiVirus; if this continues, send the startup log to support.';
  const status = document.getElementById('dashDataStatus');
  if (status) { status.textContent = 'Application bridge unavailable'; status.className = 'pill bd'; }
  document.querySelectorAll('#toolgrid button').forEach(button => { button.textContent = 'Unavailable'; button.disabled = true; });
  return;
}
const M = window.marsh;
const call = async (c, ...a) => { const r = await M.invoke(c, ...a); if (!r.ok) throw new Error(r.error); return r.data; };
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = b => b >= 1e9 ? (b / 1e9).toFixed(1) + ' GB' : b >= 1e6 ? (b / 1e6).toFixed(1) + ' MB' : b >= 1e3 ? Math.round(b / 1e3) + ' KB' : b + ' B';
const fail = e => toast(e.message || String(e));
const ago = t => { const m = Math.round((Date.now() - t) / 6e4); return m < 1 ? 'Now' : m < 60 ? m + ' min ago' : m < 1440 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' d ago'; };
document.head.insertAdjacentHTML('beforeend', `<style>
.mback{position:fixed;inset:0;z-index:20;display:grid;place-items:center;background:#0009;padding:16px}
.mdl{width:min(580px,94vw);max-height:86vh;overflow:auto;background:color-mix(in srgb,var(--bg2) 88%,transparent)}
input.in{font:inherit;color:var(--ink);background:color-mix(in srgb,var(--ink) 8%,transparent);border:1px solid color-mix(in srgb,var(--ink) 28%,transparent);border-radius:14px;padding:10px 14px;width:100%;margin:6px 0}
input.in:focus-visible{outline:2px solid var(--mint)}.sw:disabled{opacity:.4;cursor:default}.mbody p{margin:6px 0}.mbody label{font-weight:700;font-size:14px}
.activity-entry{width:100%;font:inherit;color:inherit;text-align:left;cursor:pointer;background:transparent;border:0;border-radius:12px;padding:10px 8px;margin:0}
.activity-entry:hover{background:color-mix(in srgb,var(--ink) 7%,transparent)}
.activity-entry:focus-visible{outline:2px solid var(--mint);outline-offset:2px}
</style>`);

function modal(title) {
  const b = document.createElement('div'); b.className = 'mback';
  b.innerHTML = `<div class="g card mdl" role="dialog" aria-modal="true"><h2>${esc(title)}</h2><div class="mbody"></div><div class="row"><button class="btn sm mx">Close</button></div></div>`;
  const card = b.firstChild, body = card.querySelector('.mbody');
  const k = e => { if (e.key === 'Escape') close(); };
  const close = () => { b.remove(); document.removeEventListener('keydown', k); };
  document.addEventListener('keydown', k);
  card.querySelector('.mx').onclick = close;
  b.addEventListener('pointerdown', e => { if (e.target === b) close(); });
  document.body.append(b); ro.observe(card);
  return { body, close };
}
const btn = (t, f, cls = '') => { const b = document.createElement('button'); b.className = 'btn sm ' + cls; b.textContent = t; b.onclick = f; return b; };
const itemRow = (icon, title, sub, ...ctl) => { const d = document.createElement('div'); d.className = 'item'; d.innerHTML = `<span class="i">${ic(icon)}</span><div class="t"><b>${esc(title)}</b><small>${esc(sub)}</small></div>`; d.append(...ctl); return d; };

/* ---- dashboard numbers and activity ---- */
const KI = { threat: 'bug', warn: 'alert', info: 'check', ok: 'check', block: 'ban' };
async function refresh() {
  const status = $('#dashDataStatus');
  const b = $$('#dash .stat b'), sp = $$('#dash .stat span');
  if (status) { status.textContent = 'Refreshing security data…'; status.className = 'pill wr'; }
  const requests = await Promise.allSettled([
    call('stats'),
    call('log'),
    call('settings:get'),
    call('quar:status')
  ]);
  const [statsResult, logResult, configResult, quarantineResult] = requests;
  const errors = [];

  if (statsResult.status === 'fulfilled') {
    const st = statsResult.value || {};
    b[0].textContent = Number(st.threats || 0).toLocaleString();
    sp[0].textContent = 'Known-signature files quarantined';
    b[1].textContent = Number(st.files || 0).toLocaleString();
    sp[1].textContent = 'Files inspected';
    b[3].textContent = st.defsUpdated ? new Date(st.defsUpdated).toLocaleDateString() : 'Never';
    b[3].className = st.defsUpdated ? 'ok' : 'wr';
    sp[3].textContent = 'Threat definitions updated';
  } else {
    b[0].textContent = 'Unavailable'; b[1].textContent = 'Unavailable'; b[3].textContent = 'Unavailable';
    sp[0].textContent = 'Statistics could not be loaded'; sp[1].textContent = 'Statistics could not be loaded';
    sp[3].textContent = 'Definition status unavailable';
    errors.push('statistics');
  }

  if (configResult.status === 'fulfilled') {
    const cfg = configResult.value || {};
    b[2].textContent = Number(cfg.domains || 0).toLocaleString();
    sp[2].textContent = 'Domains in signed blocklist';
    if (cfg.hashes > 0) {
      $('#heroSub').textContent = `${Number(cfg.hashes).toLocaleString()} signed malware hashes loaded. Monitoring status is shown under Protection. Keep Microsoft Defender enabled.`;
    } else {
      $('#heroSub').textContent = 'No signed malware hash definitions are loaded yet. Configure a trusted HTTPS signed bundle in Tools > Signed security updates. This app is supplemental protection; keep Microsoft Defender enabled.';
    }
  } else {
    b[2].textContent = 'Unavailable'; sp[2].textContent = 'Blocklist status unavailable';
    $('#heroSub').textContent = 'Security-definition status could not be loaded. Review the dashboard status and application logs. Browser and scam protection runs separately through the Marsh Web Protection Chrome/Edge extension. Keep Microsoft Defender enabled.';
    errors.push('security definitions');
  }

  if (logResult.status === 'fulfilled') {
    const lg = Array.isArray(logResult.value) ? logResult.value : [];
    const recent = lg.slice(0, 5);
    $('#act').innerHTML = recent.length ? recent.map((x, i) => `<button type="button" class="item activity-entry" data-activity-index="${i}" aria-label="View details for ${esc(x.title || 'activity event')}"><span class="i">${ic(KI[x.kind] || 'check')}</span><span class="t"><b>${esc(x.title || 'Activity event')}</b><small>${esc(x.detail || 'No additional details were recorded.')}</small></span><span class="pill">${ago(Number(x.t) || Date.now())}</span></button>`).join('') : '<p>Nothing yet. Run a scan to get started.</p>';
    $('#act').querySelectorAll('[data-activity-index]').forEach(button => {
      button.addEventListener('click', () => {
        const entry = recent[Number(button.dataset.activityIndex)];
        if (!entry) return;
        const detail = modal(entry.title || 'Activity details');
        const when = Number.isFinite(Number(entry.t)) ? new Date(Number(entry.t)).toLocaleString() : 'Time not recorded';
        const labels = { threat: 'Threat event', warn: 'Warning', info: 'Information', ok: 'Status', block: 'Blocked event' };
        detail.body.innerHTML = `<p><span class="pill">${esc(labels[entry.kind] || 'Activity event')}</span></p><p><b>Time:</b> ${esc(when)}</p><p><b>Details:</b></p><p style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(entry.detail || 'No additional details were recorded.')}</p>`;
      });
    });
  } else {
    $('#act').innerHTML = '<p class="wr">Recent activity could not be loaded.</p>';
    errors.push('activity log');
  }

  if (quarantineResult.status === 'fulfilled' && quarantineResult.value && quarantineResult.value.available === false) {
    errors.push('quarantine unavailable');
  } else if (quarantineResult.status === 'rejected') {
    errors.push('quarantine status');
  }

  if (status) {
    if (errors.length) {
      status.textContent = 'Some security data unavailable: ' + errors.join(', ');
      status.className = 'pill wr';
      status.title = 'Refresh to retry. Existing user data is not changed by this status check.';
    } else {
      status.textContent = 'Security data loaded';
      status.className = 'pill ok';
      status.title = 'Statistics, definitions, activity and quarantine status were read successfully.';
    }
  }
}
$('#refreshDashboard')?.addEventListener('click', () => refresh().catch(fail));
const monitorStatusRefresh = setInterval(() => { refreshRealtimeDetails(); refreshRansomDetails(); }, 5000);

M.on('event', e => { refresh(); window.drawQ(); toast(e.title); refreshRealtimeDetails(); refreshRansomDetails(); });

/* ---- shields ---- */
const SID = ['realtime', 'ransom', 'usb', 'heur', null];
let lastRealtimeStatus = null, lastRansomStatus = null;
async function refreshRealtimeDetails() {
  const small = $('#shields .item')[0]?.querySelector('small');
  if (!small) return;
  try {
    const status = await call('realtime:status');
    lastRealtimeStatus = status;
    const volumes = Array.isArray(status.volumes) ? status.volumes : [];
    const enabled = Array.isArray(shields) && !!shields[0]?.[3];
    if (!enabled) {
      small.textContent = 'Off. No Marsh real-time file observation is active; keep Windows Defender real-time protection enabled.';
      window.health?.();
      return;
    }
    const watching = Number(status.coverage || 0);
    const failed = volumes.filter(volume => !volume.watching).length;
    small.textContent = 'Best-effort user-mode observation: ' + watching + '/' + volumes.length +
      ' drive roots watched; ' + Number(status.inspected || 0).toLocaleString() +
      ' files inspected; ' + Number(status.dropped || 0).toLocaleString() +
      ' events dropped; ' + failed + ' watcher(s) unavailable. Not pre-execution protection.';
    window.health?.();
  } catch (error) {
    lastRealtimeStatus = null;
    small.textContent = 'Monitoring status unavailable. Coverage is not guaranteed; keep Windows Defender real-time protection enabled.';
    window.health?.();
  }
}

async function refreshRansomDetails() {
  const small = $('#shields .item')[1]?.querySelector('small');
  if (!small) return;
  try {
    const status = await call('ransom:status');
    lastRansomStatus = status;
    const enabled = Array.isArray(shields) && !!shields[1]?.[3];
    if (!enabled) {
      small.textContent = 'Off. No Marsh canary monitoring is active; keep Windows ransomware protection enabled.';
      window.health?.();
      return;
    }
    small.textContent = Number(status.watching || 0) + ' of ' + Number(status.canaries || 0) +
      ' canary folder watcher(s) active; ' + Number(status.failed || 0) +
      ' watcher(s) failed. Canary alerts only; no guaranteed prevention or rollback.';
    window.health?.();
  } catch {
    lastRansomStatus = null;
    small.textContent = 'Canary monitoring status unavailable. Keep Windows ransomware protection enabled.';
    window.health?.();
  }
}

window.health = function () {
  const live = shields.filter(s => s[4] !== 'extension'), off = live.filter(s => !s[3]).length, on = live.length - off;
  const realtimeEnabled = !!shields[0]?.[3];
  const ransomEnabled = !!shields[1]?.[3];
  const rtVolumes = Array.isArray(lastRealtimeStatus?.volumes) ? lastRealtimeStatus.volumes : [];
  const rtCoverage = Number(lastRealtimeStatus?.coverage || 0);
  const realtimeIssue = realtimeEnabled && (
    !lastRealtimeStatus || rtVolumes.length === 0 ||
    rtCoverage < rtVolumes.length ||
    Number(lastRealtimeStatus.failed || 0) > 0 ||
    Number(lastRealtimeStatus.dropped || 0) > 0
  );
  const ransomWatching = Number(lastRansomStatus?.watching || 0);
  const ransomCanaries = Number(lastRansomStatus?.canaries || 0);
  const ransomwareIssue = ransomEnabled && (
    !lastRansomStatus || ransomCanaries === 0 ||
    ransomWatching < ransomCanaries ||
    Number(lastRansomStatus.failed || 0) > 0
  );
  const attention = off > 0 || realtimeIssue || ransomwareIssue;
  const allSwitchesOn = live.length > 0 && !attention;
  const problems = [];
  if (off > 0) problems.push(off + ' control(s) switched off');
  if (realtimeIssue) problems.push('real-time watcher coverage needs attention');
  if (ransomwareIssue) problems.push('ransomware canary coverage needs attention');
  $('#heroTitle').textContent = attention ? 'Protection needs attention' : 'Supplemental protection active';
  $('#heroSub').textContent = `${on}/${live.length} supplemental controls are switched on.` +
    (problems.length ? ' ' + problems.join('; ') + '. ' : ' Live watcher status is currently available. ') +
    'Marsh uses best-effort user-mode monitoring, not complete pre-execution interception or guaranteed ransomware rollback. Browser and scam protection runs separately through the Marsh Web Protection Chrome/Edge extension. Keep Microsoft Defender enabled.';
  $('#ringIc').innerHTML = '<img class="hero-emblem" src="../assets/shield-mark.png" alt="Marsh shield">'; $('#ringIc').style.color = allSwitchesOn ? 'var(--mint)' : 'var(--warn)';
  if (!tm) $('#ring').style.strokeDashoffset = live.length ? 440 * Math.min(1, (off + (realtimeIssue ? 1 : 0) + (ransomwareIssue ? 1 : 0)) / live.length) * .8 : 440;
};
(async () => {
  let st = {}; try { st = await call('shield:get'); } catch (e) { fail(e); }
  const items = $$('#shields .item');
  shields.forEach((s, i) => {
    const sm = items[i] && items[i].querySelector('small');
    if (s[4] === 'extension') {
      if (sm) sm.textContent = 'Browser and scam inspection, signed domain blocking, and AI hostname explanations run in the browser extension. Manage its state from the Chrome/Edge toolbar popup.';
      return;
    }
    const id = SID[i];
    s[3] = st[id] ? 1 : 0; sws[i].forEach(b => b.setAttribute('aria-checked', !!s[3]));
    if (sm && id === 'heur') sm.textContent = 'Rule-based file indicators are active; the new ML algorithm has no validated model installed yet';
    if (sm && id === 'ransom') sm.textContent = 'Canary and file-change alerts only; no process containment or verified recovery';
    sws[i].forEach(b => b.addEventListener('click', async () => {
      const v = b.getAttribute('aria-checked') === 'true';
      try {
        await call('shield:set', id, v);
        s[3] = v ? 1 : 0;
        if (id === 'realtime') await refreshRealtimeDetails();
        if (id === 'ransom') await refreshRansomDetails();
        window.health();
      } catch (e) { fail(e); s[3] = v ? 0 : 1; sws[i].forEach(x => x.setAttribute('aria-checked', !v)); health(); }
    }));
  });
  health(); refresh(); refreshRealtimeDetails(); refreshRansomDetails();
  if (!(await call('app:admin').catch(() => true))) setTimeout(() => toast('Run as administrator to use the firewall and startup manager'), 1800);
})();

/* ---- scan ---- */
let busy = false;
window.scan = async function (label) {
  if (busy) return; mode = label || mode;
  let custom = null;
  if (mode === 'Custom scan') { try { custom = await call('dlg:target'); } catch (e) { return fail(e); } if (!custom) return; }
  busy = true; tm = true; show(1);
  $('#scanName').textContent = mode; $('#scanGo').disabled = true; $('#scanStop').disabled = false; $('#scanState').textContent = 'Scanning';
  $('#scanRes').textContent = ''; $('#scanBar').style.width = '0%'; $('#scanPath').textContent = 'Getting ready…';
  const off = M.on('scan:progress', p => {
    const pct = p.total ? p.scanned / p.total * 100 : 100 * (1 - Math.exp(-p.scanned / 150000));
    $('#scanBar').style.width = pct + '%'; $('#ring').style.strokeDashoffset = 440 * (1 - pct / 100);
    $('#scanPath').textContent = p.current + (p.found ? `   (${p.found} found)` : '');
  });
  try {
    const r = await call('scan:start', mode, custom);
    $('#scanState').textContent = r.cancelled ? 'Cancelled' : 'Finished';
    $('#scanPath').textContent = r.scanned.toLocaleString() + ' files checked in ' + (r.ms / 1000).toFixed(1) + ' s' +
      (r.incomplete ? ', ' + r.incomplete + ' incomplete hash checks' : '') +
      (r.archiveEntriesSkipped ? ', ' + r.archiveEntriesSkipped + ' archive entries skipped' : '') +
      (r.errors ? ', ' + r.errors + ' could not be read' : '');
    const el = $('#scanRes');
    const incompleteCount = Number(r.incomplete || 0), archiveSkipped = Number(r.archiveEntriesSkipped || 0), readErrors = Number(r.errors || 0);
    if (!r.threats.length && (incompleteCount || archiveSkipped || readErrors)) {
      el.innerHTML = '<b class="wr">Scan incomplete.</b><p>Some files or archive entries could not be fully inspected. No finding does not mean those items are safe. Keep Microsoft Defender enabled.</p>' ;
      const list = document.createElement('div'); list.className = 'list';
      for (const item of (r.incompleteFiles || [])) list.append(itemRow('alert', item.file, item.reason || 'Full SHA-256 inspection was not completed.'));
      if (list.childElementCount) el.append(list);
    } else if (!r.threats.length) el.innerHTML = '<b class="ok">No suspicious files detected by this scan.</b><p>This result is not a guarantee that the device is clean. Keep Microsoft Defender enabled.</p>';
    else {
      el.innerHTML = `<b class="wr">${r.threats.length} finding${r.threats.length > 1 ? 's' : ''}.</b> Exact hash matches are automatically quarantined. Heuristic and reputation results require your review.<div class="list" id="found"></div>`;
      if (incompleteCount || archiveSkipped || readErrors) {
        const note = document.createElement('p'); note.className = 'wr';
        note.textContent = incompleteCount + ' incomplete hash check(s); ' + archiveSkipped + ' archive entries skipped; ' + readErrors + ' read error(s). Some content needs another scan or a different inspection path.';
        el.append(note);
      }
      if (r.incompleteFiles && r.incompleteFiles.length) {
        for (const item of r.incompleteFiles) el.append(itemRow('alert', item.file, item.reason || 'Full SHA-256 inspection was not completed.'));
      }
      r.threats.forEach(t => {
        const label = t.signatureMatch ? 'Known hash match' : t.testSample ? 'Harmless test sample' : t.verdict === 'reputation-warning' ? 'Reputation warning' : 'Heuristic warning';
        const row = itemRow(t.quarantined ? 'bug' : 'alert', t.displayFile || t.file, label + ': ' + t.reasons.join('; '), ...(t.quarantined ? [Object.assign(document.createElement('span'), { className: 'pill ok', textContent: 'Quarantined' })]
          : [btn('Quarantine manually', async e => { try { await call('quar:add', t.file, t.reasons.join('; '), t.score, t.sha256); e.target.replaceWith(Object.assign(document.createElement('span'), { className: 'pill ok', textContent: 'Quarantined' })); refresh(); window.drawQ(); } catch (x) { fail(x); } })]));
        $('#found').append(row);
      });
    }
  } catch (e) { $('#scanState').textContent = 'Error'; $('#scanPath').textContent = e.message; }
  finally { off(); busy = false; tm = null; $('#scanGo').disabled = false; $('#scanStop').disabled = true; setTimeout(health, 600); refresh(); window.drawQ(); }
};
$('#scanGo').onclick = () => scan(); $('#quickBtn').onclick = () => scan('Quick scan');
$('#scanStop').onclick = () => call('scan:cancel');
$$('.mode').forEach(m => m.onclick = () => { if (busy) return; $$('.mode').forEach(x => x.classList.remove('on')); m.classList.add('on'); mode = m.dataset.m; $('#scanName').textContent = mode; });

/* ---- quarantine ---- */
window.drawQ = async function () {
  try {
    const l = await call('quar:list'), c = $('#qlist'); c.innerHTML = '';
    l.forEach(x => {
      const d = itemRow(x.score >= 70 ? 'bug' : 'alert', x.threat, x.origin, Object.assign(document.createElement('span'), { className: 'pill ' + (x.score >= 70 ? 'bd' : 'wr'), textContent: x.score >= 70 ? 'High' : 'Medium' }),
        btn('Restore', async () => { if (!(await call('dlg:confirm', 'Restore this file?', 'It was quarantined because it looked dangerous. Only restore it if you are sure it is safe.'))) return; try { toast('Restored to ' + await call('quar:restore', x.id)); } catch (e) { fail(e); } }),
        btn('Delete', async () => { if (!(await call('dlg:confirm', 'Delete this file for good?'))) return; try { await call('quar:delete', x.id); } catch (e) { fail(e); } }, 'bad'));
      c.append(d);
    });
    $('#qempty').hidden = l.length > 0;
  } catch (e) { fail(e); }
};
drawQ();

/* ---- firewall ---- */
const appRulesCard = $('#rules')?.closest('.card');
const appRulesHeading = appRulesCard?.querySelector('h2');
if (appRulesHeading) appRulesHeading.textContent = 'Marsh-managed app rules';
appRulesHeading?.after(Object.assign(btn('Block an app…', async () => {
  try { const f = await call('fw:pick'); if (!f) return; await call('fw:block', f); drawRules(); toast('Blocked ' + f.split(/[\\/]/).pop()); } catch (e) { fail(e); }
}), { style: 'margin-bottom:12px' }));
async function drawRules() {
  try {
    const l = await call('fw:list'), c = $('#rules'); c.innerHTML = '';
    if (!l.length) c.innerHTML = '<p>No blocked apps. Add a program to cut it off from the network.</p>';
    l.forEach(a => c.append(itemRow('ban', a.file.split(/[\\/]/).pop(), a.file, btn('Unblock', async () => { try { await call('fw:unblock', a.name); drawRules(); } catch (e) { fail(e); } }))));
  } catch (e) { fail(e); }
}
drawRules();
window.onNetMode = async i => {
  try {
    if (i === 2 && !(await call('dlg:confirm', 'Turn on Lockdown?', 'All internet access stops until you switch back to Home or Public.'))) return toast('Lockdown cancelled');
    await call('fw:mode', i);
    await refreshFirewallStatus();
  } catch (e) { fail(e); }
};

async function refreshFirewallStatus() {
  const badge = $('#firewallStatusBadge'), summary = $('#firewallStatusSummary'), list = $('#firewallProfiles');
  if (!badge || !summary || !list) return;
  badge.textContent = 'Checking'; badge.className = 'pill wr';
  summary.textContent = 'Reading active Windows Firewall profiles…';
  list.innerHTML = '';
  try {
    const status = await call('fw:status');
    const profiles = Array.isArray(status.profiles) ? status.profiles : [];
    const enabled = profiles.filter(profile => profile.enabled).length;
    badge.textContent = enabled + '/' + profiles.length + ' profiles enabled';
    badge.className = enabled === profiles.length && profiles.length > 0 ? 'pill ok' : enabled > 0 ? 'pill wr' : 'pill bd';
    summary.textContent = 'Marsh manages Windows Firewall policies, per-app rules and optional per-profile traffic logging. Logging writes to the Windows firewall log and uses disk space. Windows Firewall performs packet filtering; Marsh does not include a separate kernel firewall engine.';
    profiles.forEach(profile => {
      const detail = 'State: ' + (profile.enabled ? 'Enabled' : 'Disabled') +
        ' · Inbound default: ' + profile.defaultInboundAction +
        ' · Outbound default: ' + profile.defaultOutboundAction +
        ' · Logging blocked: ' + (profile.logBlocked ? 'On' : 'Off') +
        ' · Logging allowed: ' + (profile.logAllowed ? 'On' : 'Off') +
        ' · Log file: ' + (profile.logFileName || 'Windows default') +
        ' · Max log size: ' + Number(profile.logMaxSizeKilobytes || 0).toLocaleString() + ' KB';
      const blockedLogging = btn(profile.logBlocked ? 'Turn off blocked logging' : 'Log blocked traffic', async () => {
        try {
          await call('fw:logging', profile.name, !profile.logBlocked, profile.logAllowed);
          toast(profile.name + ' blocked-traffic logging updated and verified');
          await refreshFirewallStatus();
        } catch (error) { fail(error); }
      });
      const allowedLogging = btn(profile.logAllowed ? 'Turn off allowed logging' : 'Log allowed traffic', async () => {
        try {
          await call('fw:logging', profile.name, profile.logBlocked, !profile.logAllowed);
          toast(profile.name + ' allowed-traffic logging updated and verified');
          await refreshFirewallStatus();
        } catch (error) { fail(error); }
      });
      list.append(itemRow(profile.enabled ? 'shield' : 'alert', profile.name + ' profile', detail,
        blockedLogging, allowedLogging));
    });
    if (!profiles.length) list.append(Object.assign(document.createElement('p'), { textContent: 'Windows did not return any firewall profiles.' }));
  } catch (error) {
    badge.textContent = 'Unavailable'; badge.className = 'pill bd';
    summary.textContent = 'Windows Firewall status could not be read: ' + (error.message || String(error));
  }
}
$('#firewallRefresh')?.addEventListener('click', refreshFirewallStatus);
refreshFirewallStatus();

/* ---- native Windows service status ---- */
async function refreshNativeService() {
  const badge = $('#nativeServiceBadge'), summary = $('#nativeServiceSummary');
  if (!badge || !summary) return;
  badge.textContent = 'Checking'; badge.className = 'pill wr';
  try {
    const status = await call('native-service:status');
    if (status.running) {
      badge.textContent = 'Running'; badge.className = 'pill ok';
      summary.textContent = `Marsh Protection Service ${status.version || ''} is running. Native Authenticode verification is available. The scanner and real-time monitoring still run in the desktop process in this release.`;
    } else {
      badge.textContent = 'Not connected'; badge.className = 'pill wr';
      summary.textContent = 'The native service is not installed or is not responding. The 0.5.11 installer attempts to install it automatically. Existing desktop scanning remains available; Authenticode uses its PowerShell fallback. If setup reported a service error, run install-service.bat as administrator from the installed resources/native-service folder, then refresh.';
    }
  } catch (error) {
    badge.textContent = 'Unavailable'; badge.className = 'pill bd';
    summary.textContent = `Native service status could not be checked: ${error.message}`;
  }
}
$('#nativeServiceRefresh')?.addEventListener('click', refreshNativeService);
$('#nativeServiceInstallHelp')?.addEventListener('click', () => {
  const m = modal('Install native protection service');
  m.body.innerHTML = '<p>1. Build MarshAntiVirus with the Windows C++ workload and CMake installed.</p><p>2. Install the desktop application.</p><p>3. Open the installed app resources folder, then <code>native-service</code>.</p><p>4. Right-click <code>install-service.bat</code> and choose <b>Run as administrator</b>.</p><p>5. Restart MarshAntiVirus and refresh this status.</p><p>The service currently provides read-only health and WinVerifyTrust Authenticode verification. File scanning and real-time monitoring have not yet moved into the service.</p>';
});
refreshNativeService();

function postureLabel(value) {
  const labels = {
    enabled: 'Enabled',
    disabled: 'Disabled',
    unknown: 'Could not verify',
    running: 'Running',
    'configured-not-running': 'Configured, but not running',
    'not-configured': 'Not configured',
    'not-reported-running': 'Not reported as running',
    'audit': 'Audit mode',
    'audit-configured-not-running': 'Audit mode configured, but not running',
    block: 'Block mode',
    warn: 'Warn mode',
    basic: 'Basic cloud protection reporting',
    advanced: 'Advanced cloud protection reporting',
    'block-disk-modification-only': 'Blocks disk modification only',
    'audit-disk-modification-only': 'Audit mode for disk modification',
    'not-included-in-this-build': 'Not included in this build',
    'not-installed': 'Not installed',
    'not-registered': 'Not registered'
  };
  return labels[value] || 'Could not verify';
}
function tpmLabel(tpm) {
  if (!tpm || tpm.present === 'unknown') return 'Could not verify TPM presence';
  if (tpm.present === 'disabled') return 'Not present';
  if (tpm.ready === 'enabled') return 'Present and ready';
  if (tpm.ready === 'disabled') return 'Present, but not ready';
  return 'Present; readiness could not be verified';
}
function asrSummary(asr) {
  if (!asr || asr.state !== 'reported' || !asr.counts) return 'Could not verify';
  const c = asr.counts;
  return `${c.block} block, ${c.audit} audit, ${c.warn} warn, ${c.disabled} disabled, ${c.notConfigured} not configured`;
}
async function refreshPlatformSecurity() {
  const badge = $('#platformPostureBadge'), summary = $('#platformPostureSummary'), list = $('#platformPostureList');
  if (!badge || !summary || !list) return;
  badge.textContent = 'Checking'; badge.className = 'pill wr';
  list.replaceChildren();
  try {
    const report = await call('security:posture');
    const os = report.operatingSystem;
    const osLabel = os?.caption ? `${os.caption}${os.build ? ` (build ${os.build})` : ''}` : 'Could not verify';
    const rows = [
      ['Windows version', osLabel],
      ['Secure Boot', postureLabel(report.secureBoot)],
      ['TPM', tpmLabel(report.tpm)],
      ['Virtualization-based security', postureLabel(report.vbs)],
      ['Credential Guard', postureLabel(report.credentialGuard)],
      ['Memory Integrity (HVCI)', postureLabel(report.hvci)],
      ['Kernel-mode stack protection', postureLabel(report.kernelStackProtection)],
      ['Secure Launch', postureLabel(report.secureLaunch)],
      ['SMM firmware measurement', postureLabel(report.smmFirmwareMeasurement)],
      ['Hypervisor-enforced paging translation', postureLabel(report.hypervisorEnforcedPagingTranslation)],
      ['Vulnerable-driver blocklist policy', postureLabel(report.vulnerableDriverBlocklist)],
      ['Defender real-time protection', postureLabel(report.defender?.realtime)],
      ['Defender behavior monitoring', postureLabel(report.defender?.behaviorMonitoring)],
      ['Defender network protection', postureLabel(report.defender?.networkProtection)],
      ['Potentially unwanted app protection', postureLabel(report.defender?.puaProtection)],
      ['Defender cloud protection', postureLabel(report.defender?.cloudProtection)],
      ['Defender Tamper Protection', postureLabel(report.defender?.tamperProtection)],
      ['Attack Surface Reduction rules', asrSummary(report.defender?.asr)],
      ['Controlled Folder Access', postureLabel(report.controlledFolderAccess)],
      ['Marsh file-system minifilter', postureLabel(report.marsh?.minifilter)],
      ['Marsh ELAM', postureLabel(report.marsh?.elam)],
      ['Marsh PPL registration', postureLabel(report.marsh?.ppl)]
    ];
    const defenderCoreActive = report.defender?.antivirus === 'enabled' && report.defender?.realtime === 'enabled' &&
      report.defender?.behaviorMonitoring === 'enabled' && report.controlledFolderAccess === 'enabled';
    const defenderNetworkActive = report.defender?.networkProtection === 'enabled' && report.defender?.cloudProtection !== 'disabled';
    const defenderLayersActive = defenderCoreActive && defenderNetworkActive;
    const enableButton = $('#enableDefenderProtection');
    if (enableButton) {
      enableButton.disabled = defenderLayersActive;
      enableButton.textContent = defenderLayersActive ? 'Defender file, ransomware + web protection enabled' :
        defenderCoreActive ? 'Enable Defender web/phishing protection' : 'Enable Defender file, ransomware + web protection';
    }
    for (const [name, value] of rows) list.append(itemRow('cpu', name, value));
    badge.textContent = 'Read-only assessment'; badge.className = 'pill wr';
    summary.textContent = defenderLayersActive
      ? 'Windows confirms Defender real-time scanning, behavior monitoring, Controlled Folder Access and Network Protection block mode. These Windows-owned controls provide system-wide file, ransomware and malicious-site protection; Marsh’s own file watchers remain supplemental and Marsh does not yet have its own kernel minifilter.'
      : defenderCoreActive
        ? 'Windows confirms Defender real-time scanning, behavior monitoring and Controlled Folder Access. Network Protection is not confirmed in block mode, so phishing/malicious-site coverage remains incomplete. Use the button to request it; Marsh page indicators remain supplemental.'
        : 'Windows security settings were collected. Use the button to request Defender real-time scanning, behavior monitoring, Controlled Folder Access and Network Protection block mode. Windows may reject changes because of Tamper Protection, another antivirus provider or policy; Marsh reports the actual state.';
  } catch (error) {
    badge.textContent = 'Unavailable'; badge.className = 'pill bd';
    summary.textContent = 'Windows security posture could not be assessed: ' + (error.message || String(error));
    list.append(itemRow('alert', 'Assessment unavailable', 'No settings are assumed to be enabled when Windows cannot report them.'));
  }
}
$('#enableDefenderProtection')?.addEventListener('click', async () => {
  const button = $('#enableDefenderProtection');
  const approved = await call('dlg:confirm', 'Enable Microsoft Defender protections?', 'Marsh will ask Windows to enable real-time file scanning, behavior monitoring, script scanning, Controlled Folder Access and Network Protection block mode. Network Protection helps block connections to known malicious or suspicious domains across supported apps. Controlled Folder Access can stop untrusted apps from changing protected files, so some legitimate apps may need your review in Windows Security. This requires administrator approval. Marsh will not disable Tamper Protection, alter allowlists or enable cloud reporting without your choice.');
  if (!approved) return;
  button.disabled = true;
  try {
    await call('defender:enable-protection');
    toast('Windows accepted the Defender protection request. Refreshing the actual file, ransomware and web protection states.');
  } catch (error) { fail(error); }
  finally { button.disabled = false; await refreshPlatformSecurity(); }
});
$('#platformPostureRefresh')?.addEventListener('click', refreshPlatformSecurity);
refreshPlatformSecurity();

function driverClassificationLabel(value) {
  const labels = {
    'known-malware-hash-match': 'Exact malware hash match — urgent review',
    'heuristic-review': 'Static indicators — review required',
    'signature-review': 'Signature not verified — review',
    'not-assessed': 'File not inspected',
    'incomplete-inspection': 'Incomplete inspection — review',
    'structure-review': 'Driver image structure — review',
    'low-confidence-indicators': 'Low-confidence indicators — informational',
    'no-known-indicators': 'No known indicators found'
  };
  return labels[value] || 'Unclassified — review';
}
async function refreshDriverAudit() {
  const badge = $('#driverAuditBadge'), summary = $('#driverAuditSummary');
  const list = $('#driverAuditList'), button = $('#driverAuditRefresh');
  if (!badge || !summary || !list || !button) return;
  button.disabled = true;
  badge.textContent = 'Inspecting';
  badge.className = 'pill wr';
  summary.textContent = 'Collecting the Windows driver inventory, checking catalog-aware signature evidence, hashing driver files, and inspecting bounded PE metadata. No driver settings will be changed.';
  list.replaceChildren();
  try {
    const report = await call('drivers:audit');
    const counts = report.summary?.counts || {};
    const total = Number(report.totalReported || report.returned || 0);
    summary.textContent =
      `Inspected ${Number(counts.inspected || 0)} of ${total} registered driver images. ` +
      `${Number(counts.knownMalwareHashMatches || 0)} exact malware hash matches; ` +
      `${Number(counts.heuristicReviews || 0)} heuristic reviews; ` +
      `${Number(counts.signatureReviews || 0)} signature reviews; ` +
      `${Number(counts.incompleteInspections || 0)} incomplete inspections; ` +
      `${Number(counts.structureReviews || 0)} structure reviews; ` +
      `${Number(counts.lowConfidenceIndicators || 0)} low-confidence indicators; ` +
      `${Number(counts.noKnownIndicators || 0)} with no known indicators. ` +
      (report.truncated ? 'The inventory limit was reached; not every driver image was included. ' : '') +
      (report.pnpAssociationAvailable ? 'Plug-and-Play package binaries were cross-referenced through Windows file associations. ' :
        'Windows could not provide Plug-and-Play file associations; this inventory may omit package-only driver images. ') +
      'This was a read-only assessment; Marsh made no driver changes.';
    const items = Array.isArray(report.items) ? report.items : [];
    if (!items.length) {
      list.append(itemRow('info', 'No driver entries returned', 'Windows did not report any registered driver image paths for inspection.'));
    }
    for (const driver of items.slice(0, 80)) {
      const details = [
        driver.name,
        driver.path,
        'State: ' + (driver.state || 'Unknown') + ' · Start mode: ' + (driver.startMode || 'Unknown') +
          (driver.serviceType ? ' · Type: ' + driver.serviceType : ''),
        driver.providers?.length ? 'Provider(s): ' + driver.providers.join(', ') : '',
        driver.signers?.length ? 'PnP signer(s): ' + driver.signers.join(', ') : '',
        driver.metadataAmbiguous ? 'Windows package metadata differs across associated device records; provider/signer identity is not treated as a trust decision.' : '',
        driver.pnpReportedSigned === true ? 'PnP reports a signed driver package' :
          driver.pnpReportedSigned === false ? 'PnP reports an unsigned driver package' : '',
        driver.version ? 'Version: ' + driver.version : '',
        driver.infName ? 'Package: ' + driver.infName : '',
        'Windows signature status: ' + (driver.signatureStatus || 'Unavailable'),
        driver.signerSubject ? 'Certificate subject: ' + driver.signerSubject : '',
        driver.sha256 ? 'SHA-256: ' + driver.sha256 : '',
        driver.reasons?.length ? 'Indicators: ' + driver.reasons.join('; ') : '',
        driver.explanation || '',
        driver.inspectionError ? 'Inspection error: ' + driver.inspectionError : ''
      ].filter(Boolean).join(' · ');
      list.append(itemRow('cpu',
        (driver.displayName || driver.name || 'Unnamed driver') + ' — ' + driverClassificationLabel(driver.classification),
        details));
    }
    if (items.length > 80) list.append(itemRow('info', 'Additional entries not displayed', `${items.length - 80} more driver records were inspected; the summary includes them.`));
    badge.textContent = 'Read-only audit complete';
    badge.className = counts.knownMalwareHashMatches || counts.heuristicReviews || counts.signatureReviews ? 'pill wr' : 'pill';
  } catch (error) {
    badge.textContent = 'Unavailable';
    badge.className = 'pill bd';
    summary.textContent = 'Driver inspection failed: ' + (error.message || String(error)) + '. No driver was changed.';
    list.append(itemRow('alert', 'Inspection unavailable', 'Marsh did not take any action on Windows drivers.'));
  } finally {
    button.disabled = false;
  }
}
$('#driverAuditRefresh')?.addEventListener('click', refreshDriverAudit);

/* ---- tools ---- */
const tool = n => $$('#toolgrid .card').find(c => c.querySelector('h2').textContent === n);
const setTool = (n, text, label, f) => { const c = tool(n); if (!c) return; if (text) c.querySelector('p').textContent = text; const b = c.querySelector('button'); if (label) b.textContent = label; b.onclick = f; b.disabled = false; return c; };

setTool('Junk cleaner', 'Clear old temp files, crash dumps and caches. Files younger than 2 hours are left alone.', 'Check junk files', async () => {
  const m = modal('Junk cleaner'); m.body.innerHTML = '<p>Checking…</p>';
  try {
    const r = await call('tools:junk', false);
    m.body.innerHTML = `<p><b>${fmt(r.bytes)}</b> in ${r.files.toLocaleString()} files can be cleared.</p>`;
    if (r.files) m.body.append(btn('Clear now', async e => { e.target.disabled = true; try { const x = await call('tools:junk', true); m.body.innerHTML = `<p class="ok"><b>Freed ${fmt(x.bytes)}</b> from ${x.files.toLocaleString()} files. Files in use were skipped.</p>`; } catch (er) { fail(er); } }, 'pri'));
  } catch (e) { m.body.innerHTML = '<p class="bd">' + esc(e.message) + '</p>'; }
});

setTool('Startup manager', 'See what launches with Windows and switch it off without deleting it.', 'Open startup manager', async () => {
  const m = modal('Startup manager');
  try {
    const l = await call('tools:startup');
    if (!l.length) m.body.innerHTML = '<p>No startup entries found, or this is not Windows.</p>';
    l.forEach(x => {
      const s = sw(x.enabled, async v => { try { await call('tools:startupSet', x.scope, x.name, v); toast(x.name + (v ? ' will start with Windows' : ' will not start')); } catch (e) { fail(e); s.setAttribute('aria-checked', !v); } });
      m.body.append(itemRow('power', x.name, x.cmd, s));
    });
  } catch (e) { m.body.innerHTML = '<p class="bd">' + esc(e.message) + '</p>'; }
});

setTool('Password breach check', 'Check whether a password has appeared in known data breaches. Only the first 5 characters of its hash leave this computer.', 'Check a password', () => {
  const m = modal('Password breach check');
  m.body.innerHTML = '<label>Password to check</label><input class="in" type="password" autocomplete="off" id="pwq"><p id="pwr"></p>';
  m.body.append(btn('Check', async () => {
    const v = $('#pwq').value; if (!v) return; $('#pwr').textContent = 'Checking…';
    try { const n = await call('tools:pwned', v); $('#pwr').innerHTML = n ? `<b class="bd">Found ${n.toLocaleString()} times in breaches.</b> Don’t use it anywhere.` : '<b class="ok">Not found in known breaches.</b> That doesn’t make it strong, so use a long, unique one.'; $('#pwq').value = ''; }
    catch (e) { $('#pwr').textContent = e.message; }
  }, 'pri'));
});

setTool('File shredder', 'Overwrite files three times before deleting them. On SSDs this can’t be guaranteed, so use full-disk encryption too.', 'Choose files to shred', async () => {
  try {
    const f = await call('dlg:files'); if (!f.length) return;
    if (!(await call('dlg:confirm', `Shred ${f.length} file${f.length > 1 ? 's' : ''} permanently?`, f.slice(0, 5).join('\n') + (f.length > 5 ? '\n…' : '') + '\n\nThis cannot be undone.'))) return;
    toast(`Shredded ${await call('tools:shred', f)} file(s)`);
  } catch (e) { fail(e); }
});

setTool('Windows VPN connections', 'Manage VPN profiles already configured in Windows. Marsh does not operate VPN servers, sell VPN access or collect VPN passwords.', 'Manage VPN profiles', async () => {
  const m = modal('Windows VPN connections');
  const body = m.body;
  const render = async () => {
    body.innerHTML = '<p>Reading VPN profiles configured in Windows…</p>';
    try {
      const profiles = await call('vpn:list');
      body.innerHTML = profiles.length ? `<p>${profiles.length} Windows VPN profile(s) found. Credentials and authentication are handled by Windows.</p>` : '<p>No Windows VPN profiles were found. Add a provider or workplace VPN in Windows Settings first.</p>';
      profiles.forEach(profile => {
        const row = itemRow('wifi', profile.name, `${profile.server || 'Server not reported'} · ${profile.scope} · ${profile.status}${profile.splitTunneling ? ' · Split tunnelling' : ''}`,
          btn('Connect', async () => { try { await call('vpn:connect', profile.name); toast('Opened Windows VPN connection for ' + profile.name); } catch (e) { fail(e); } }),
          btn('Disconnect', async () => { try { await call('vpn:disconnect', profile.name); toast('Disconnected ' + profile.name); await render(); } catch (e) { fail(e); } }, 'bad'));
        body.append(row);
      });
      body.append(btn('Open Windows VPN settings', async () => { try { await call('vpn:settings'); } catch (e) { fail(e); } }, 'pri'));
      body.append(btn('Refresh profiles', render));
      if (!profiles.length) body.append(Object.assign(document.createElement('p'), { textContent: 'No VPN tunnel is included with MarshAntiVirus. You need a VPN provider or a VPN server you administer.' }));
    } catch (e) { body.innerHTML = `<p class="bd">${esc(e.message)}</p>`; body.append(btn('Open Windows VPN settings', async () => { try { await call('vpn:settings'); } catch (x) { fail(x); } })); }
  };
  await render();
});

setTool('Email attachment scanner', 'Scan saved email attachments locally before opening them. Marsh does not log into your email account or inspect mail in the background.', 'Choose attachments to scan', async () => {
  let files;
  try { files = await call('dlg:files'); } catch (e) { return fail(e); }
  if (!files.length) return;
  if (files.length > 50) return toast('Choose no more than 50 attachments at a time');
  const approved = await call('dlg:confirm', `Scan ${files.length} selected attachment(s)?`, files.slice(0, 8).join('\n') + (files.length > 8 ? '\n…' : '') + '\n\nFile contents are inspected locally and are not uploaded. If you configured VirusTotal, eligible file hashes may be sent for reputation lookups; file contents are not sent.');
  if (!approved) return;
  const m = modal('Email attachment scan');
  m.body.innerHTML = '<p>Inspecting selected attachments with local Marsh definitions and heuristics…</p>';
  m.body.append(btn('Cancel scan', async () => { try { await call('scan:cancel'); toast('Attachment scan cancellation requested'); } catch (e) { fail(e); } }));
  try {
    const result = await call('attachments:scan', files);
    m.body.innerHTML = '<p><b>' + result.scanned.toLocaleString() + '</b> attachment(s) inspected in ' + (result.ms / 1000).toFixed(1) + ' seconds. ' + Number(result.incomplete || 0) + ' incomplete hash checks; ' + Number(result.archiveEntriesSkipped || 0) + ' archive entries skipped; ' + result.errors.toLocaleString() + ' read errors.</p>';
    if (!result.threats.length && !result.incomplete && !result.archiveEntriesSkipped && !result.errors) m.body.append(Object.assign(document.createElement('p'), { className: 'ok', textContent: 'No suspicious findings were returned. This is not a guarantee that an attachment is safe.' }));
    if (result.incomplete || result.archiveEntriesSkipped || result.errors) {
      m.body.append(Object.assign(document.createElement('p'), { className: 'wr', textContent: 'Some attachments or archive entries could not be fully inspected. No finding does not mean those items are safe.' }));
      for (const item of (result.incompleteFiles || [])) m.body.append(itemRow('alert', item.file, item.reason || 'Full SHA-256 inspection was not completed.'));
    }
    for (const finding of result.threats) {
      const status = finding.quarantined ? 'Exact signed signature match; quarantined.' : finding.testSample ? 'Harmless antivirus test sample detected.' : 'Review required; heuristic findings are not proof of malware.';
      const row = itemRow(finding.signatureMatch ? 'bug' : 'alert', finding.displayFile || finding.file, `${status} ${finding.reasons.join('; ')}`,
        ...(finding.quarantined ? [Object.assign(document.createElement('span'), { className: 'pill ok', textContent: 'Quarantined' })] : [btn('Quarantine manually', async e => {
          try { await call('quar:add', finding.file, finding.reasons.join('; '), finding.score, finding.sha256 || null); e.target.replaceWith(Object.assign(document.createElement('span'), { className: 'pill ok', textContent: 'Quarantined' })); window.drawQ(); refresh(); }
          catch (error) { fail(error); }
        })]));
      m.body.append(row);
    }
  } catch (e) { m.body.innerHTML = `<p class="bd">${esc(e.message)}</p>`; }
});

setTool('Camera & microphone privacy', 'Review permission records exposed by Windows and open its built-in camera and microphone privacy controls. Marsh does not secretly intercept device access.', 'Audit privacy access', async () => {
  const m = modal('Camera & microphone privacy');
  const body = m.body;
  const render = async () => {
    body.innerHTML = '<p>Reading Windows privacy permission records…</p>';
    try {
      const rows = await call('privacy:audit');
      body.innerHTML = '<p>Windows controls which applications may access your camera and microphone. Marsh reads available permission and recent-use records; it does not override Windows privacy policy.</p>';
      if (!rows.length) body.append(Object.assign(document.createElement('p'), { textContent: 'Windows did not expose any per-app access records. Use the privacy settings below to review permissions.' }));
      rows.forEach(entry => {
        const label = entry.capability === 'webcam' ? 'Camera' : 'Microphone';
        const used = entry.lastUsedStart ? new Date(entry.lastUsedStart).toLocaleString() : 'No last-use timestamp recorded';
        body.append(itemRow(entry.capability === 'webcam' ? 'camera' : 'mail', `${label}: ${entry.app}`, `${entry.scope} · Permission: ${entry.permission} · Last access: ${used}`));
      });
      body.append(btn('Open camera privacy settings', async () => { try { await call('privacy:open', 'webcam'); } catch (e) { fail(e); } }, 'pri'));
      body.append(btn('Open microphone privacy settings', async () => { try { await call('privacy:open', 'microphone'); } catch (e) { fail(e); } }, 'pri'));
      body.append(btn('Refresh audit', render));
    } catch (e) {
      body.innerHTML = `<p class="bd">${esc(e.message)}</p>`;
      body.append(btn('Open camera privacy settings', async () => { try { await call('privacy:open', 'webcam'); } catch (x) { fail(x); } }));
      body.append(btn('Open microphone privacy settings', async () => { try { await call('privacy:open', 'microphone'); } catch (x) { fail(x); } }));
    }
  };
  await render();
});

setTool('Microsoft Defender', 'Use the built-in Windows antivirus engine for native scans, security-intelligence updates and recent detections. MarshAntiVirus does not disable Defender.', 'Open Defender controls', async () => {
  const m = modal('Microsoft Defender');
  const status = document.createElement('div');
  const actions = document.createElement('div'); actions.className = 'row';
  m.body.append(status, actions);
  async function loadStatus() {
    status.innerHTML = '<p>Reading Windows Security status…</p>';
    try {
      const s = await call('defender:status');
      const rows = [
        ['Antivirus service', s.serviceEnabled], ['Antivirus engine', s.antivirusEnabled],
        ['Real-time protection', s.realTimeProtectionEnabled], ['Behaviour monitoring', s.behaviorMonitoringEnabled],
        ['Downloaded file inspection', s.ioavProtectionEnabled], ['Network inspection service', s.networkInspectionEnabled],
        ['Tamper protection', s.tamperProtected]
      ];
      status.innerHTML = `<p><b class="${s.antivirusEnabled && s.realTimeProtectionEnabled ? 'ok' : 'wr'}">${s.antivirusEnabled && s.realTimeProtectionEnabled ? 'Microsoft Defender reports antivirus and real-time protection enabled.' : 'Microsoft Defender is not reporting full real-time protection.'}</b></p><div class="list">${rows.map(([name, value]) => `<div class="item"><div class="t"><b>${esc(name)}</b><small>${value ? 'Enabled' : 'Disabled or unavailable'}</small></div></div>`).join('')}<div class="item"><div class="t"><b>Security intelligence</b><small>${s.signatureUpdated ? new Date(s.signatureUpdated).toLocaleString() : 'Not reported'}</small></div></div><div class="item"><div class="t"><b>Cloud protection reporting</b><small>${esc(s.cloudProtectionLevel)}</small></div></div><div class="item"><div class="t"><b>Potentially unwanted application setting</b><small>${esc(s.puaProtection)}</small></div></div><div class="item"><div class="t"><b>Network protection setting</b><small>${esc(s.networkProtection)}</small></div></div><div class="item"><div class="t"><b>Controlled Folder Access setting</b><small>${esc(s.controlledFolderAccess)}</small></div></div></div><p>These values are read-only. MarshAntiVirus does not change Windows Security policy.</p>`;
    } catch (e) { status.innerHTML = `<p class="bd">${esc(e.message)}</p>`; }
  }
  async function startDefenderScan(mode) {
    let target = null;
    if (mode === 'Custom scan') { target = await call('dlg:target'); if (!target) return; }
    const accepted = await call('dlg:confirm', `Start Microsoft Defender ${mode.toLowerCase()}?`, 'Windows Security will run this scan independently of MarshAntiVirus. Scan duration and results are controlled by Windows.');
    if (!accepted) return;
    status.innerHTML = '<p>Submitting scan request to Windows Security…</p>';
    try {
      const result = await call('defender:scan', mode, target);
      status.innerHTML = `<p class="ok"><b>Windows accepted the ${esc(result.scanType)} scan request.</b></p><p>Requested: ${esc(new Date(result.requestedAt).toLocaleString())}</p><p>Windows Security runs the scan separately; check Protection history for its results.</p>`;
    } catch (e) { status.innerHTML = `<p class="bd">${esc(e.message)}</p>`; }
  }
  async function updateDefinitions() {
    status.innerHTML = '<p>Updating Microsoft Defender security intelligence…</p>';
    try { const result = await call('defender:update'); status.innerHTML = `<p class="ok">Windows Security reported the signature update request complete.</p><p>${esc(result.SignatureUpdated || 'The current signature timestamp was not returned.')}</p>`; }
    catch (e) { status.innerHTML = `<p class="bd">${esc(e.message)}</p>`; }
  }
  async function history() {
    status.innerHTML = '<p>Loading recent Microsoft Defender detections…</p>';
    try {
      const rows = await call('defender:history');
      status.innerHTML = rows.length ? '<h2>Recent detections</h2>' : '<p>No recent detections were returned by Windows Security.</p>';
      rows.forEach(row => status.append(itemRow('alert', row.threatId ? `Threat ${row.threatId}` : 'Windows Defender detection', `${row.detectedAt ? new Date(row.detectedAt).toLocaleString() : 'Unknown date'} · ${row.actionSuccess ? 'Action succeeded' : 'Action not confirmed'} · ${row.process || 'Process not reported'} · ${(row.resources || []).join(', ')}`)));
    } catch (e) { status.innerHTML = `<p class="bd">${esc(e.message)}</p>`; }
  }
  actions.append(
    btn('Refresh status', loadStatus),
    btn('Update definitions', updateDefinitions, 'pri'),
    btn('Quick scan', () => startDefenderScan('Quick scan')),
    btn('Full scan', () => startDefenderScan('Full scan')),
    btn('Custom scan', () => startDefenderScan('Custom scan')),
    btn('Recent detections', history)
  );
  await loadStatus();
});

setTool('Running app scan', 'Inspect the on-disk executable images associated with running Windows processes. This does not inspect live process memory or stop processes.', 'Scan running apps', async () => {
  const m = modal('Running application scan');
  m.body.innerHTML = '<p>Collecting executable paths and inspecting unique files…</p>';
  try {
    const r = await call('processes:scan');
    m.body.innerHTML = `<p><b>${r.scanned.toLocaleString()}</b> executable images inspected from <b>${r.processes.toLocaleString()}</b> processes. ${r.errors.toLocaleString()} read errors.</p><p>This checks executable files on disk and evaluates a small set of process-lineage indicators. It does not inspect process memory, suspend or terminate running applications. Behaviour indicators are advisory and require review.</p>`;
    if (r.processAlerts && r.processAlerts.length) {
      const alerts = document.createElement('div'); alerts.className = 'list';
      alerts.append(Object.assign(document.createElement('h2'), { textContent: 'Process behaviour indicators' }));
      r.processAlerts.forEach(item => alerts.append(itemRow('alert', `${item.process} (PID ${item.pid})`, `${item.reason} · Parent: ${item.parent} (PID ${item.parentPid}) · Review required`)));
      m.body.append(alerts);
    }
    if (r.threats.length) {
      const list = document.createElement('div'); list.className = 'list'; m.body.append(list);
      r.threats.forEach(t => {
        const row = itemRow(t.signatureMatch ? 'bug' : 'alert', t.displayFile || t.file, `${t.verdict}: ${(t.processes || []).join(', ')} · ${t.reasons.join('; ')}`,
          ...(t.quarantined ? [Object.assign(document.createElement('span'), { className: 'pill ok', textContent: 'Quarantined' })] : [btn('Quarantine manually', async e => { try { await call('quar:add', t.file, t.reasons.join('; '), t.score, t.sha256 || null); e.target.replaceWith(Object.assign(document.createElement('span'), { className: 'pill ok', textContent: 'Quarantined' })); refresh(); window.drawQ(); } catch (error) { fail(error); } })]));
        list.append(row);
      });
    } else m.body.append(Object.assign(document.createElement('p'), { className: 'ok', textContent: 'No findings were returned by the local file heuristics or configured hash definitions.' }));
  } catch (e) { m.body.innerHTML = `<p class="bd">${esc(e.message)}</p>`; }
});

setTool('Browser protection', 'Chrome/Edge extension: signed domain blocking, post-load local page/link analysis, bounded inline/external JavaScript inspection, and credential-form indicators. It may warn or redirect after scripts have begun running; it does not guarantee pre-execution blocking, inspect every network response, or scan downloaded files.', 'Installation instructions', () => {
  const m = modal('Marsh Web Protection for Chrome and Edge');
  m.body.innerHTML = `<p><b>Companion extension included in this release.</b></p><ol><li>Open Chrome or Edge and go to its Extensions page.</li><li>Enable Developer mode.</li><li>Choose “Load unpacked”.</li><li>Select the <code>browser-extension</code> folder from the extracted MarshAntiVirus project, or <code>resources\\browser-extension</code> beside the installed app's ASAR package.</li><li>Pin Marsh Web Protection and use its popup to update the threat list.</li></ol><p>The extension independently verifies the same Ed25519-signed definition bundle using its pinned public key, then installs up to 5,000 browser-native domain-blocking rules. It refreshes every 30 minutes and checks immediately when the extension starts or is updated. The popup asks for host permission only for the HTTPS feed host you choose.</p><p>The extension performs ongoing local inspection after document load, rechecking relevant DOM/text/attribute changes and single-page-app History API route changes with coalesced, non-overlapping scans. It inspects bounded visible page text, displayed link destinations, forms, frames, inline JavaScript and a bounded sample of external JavaScript (up to 8 scripts, 128 KiB each, within a 1 MiB total script-text budget; at most 20 fetches per tab per minute, 120 per minute across the extension, and 8 concurrent fetches). External script requests omit cookies and referrers and reject redirects. Known-good domains suppress typo warnings only; their page contents are still inspected. Live page snapshots are inspected locally and are not uploaded. Only the blocked hostname may be sent to the configured Groq service for an optional advisory AI explanation; the result never changes the block decision. This inspection runs after the page has begun loading. It may warn or redirect after some page scripts have already executed; it is not pre-execution website blocking. It does not inspect every network response, scan downloaded files, or guarantee detection of all phishing or malware pages.</p>`;
});

/* Password manager intentionally excluded from Marsh's user-facing features. */

/* signed updates and keys */
{
  const d = document.createElement('div'); d.className = 'g card';
  d.innerHTML = `<div class="mode" style="cursor:default"><div class="big">${ic('cpu', 34)}</div></div><h2>Signed security updates</h2><p>The official Marsh feed is preconfigured. Only definitions signed by the public key pinned in this installer are accepted; the website URL does not make arbitrary signing keys trusted.</p>`;
  d.append(Object.assign(btn('Open signed updates', async () => {
    const m = modal('Signed security updates'); let s;
    try { s = await call('settings:get'); } catch (e) { return fail(e); }
    const ds = s.definitions || {};
    m.body.innerHTML = `<p><b>${Number(s.hashes || 0).toLocaleString()}</b> signed malware hashes loaded; <b>${Number(ds.allowlistHashes || 0).toLocaleString()}</b> signed allowlist hashes; <b>${Number(s.domains || 0).toLocaleString()}</b> blocked domains.</p>
      <p class="${ds.keyConfigured ? 'ok' : 'wr'}">${ds.keyConfigured ? 'An Ed25519 trust key is pinned.' : 'No Ed25519 trust key is configured. Updates are disabled until a key is generated and pinned.'}</p>
      <p class="${ds.loaded ? 'ok' : 'wr'}">${ds.loaded ? `Verified bundle sequence ${ds.sequence}; expires ${new Date(ds.expiresAt).toLocaleString()}.` : esc(ds.error || 'No verified bundle is installed.')}</p>
      <label>Official Marsh signed definitions URL (HTTPS JSON)</label><input class="in" id="usigned" value="${esc(s.signedFeedUrl || '')}" placeholder="https://muddy-unit-9c45.mmmmarshy8172.workers.dev/">
      <label>VirusTotal API key (optional; sends file hashes only)</label><input class="in" id="uv" type="password" placeholder="${s.vtKeySet ? 'Saved securely; enter a new key to replace' : 'Paste API key'}" autocomplete="new-password">
      <label>MalwareBazaar API key (optional; sends file hashes only)</label><input class="in" id="umb" type="password" placeholder="${s.mbKeySet ? 'Saved securely; enter a new key to replace' : 'Paste API key'}" autocomplete="new-password">
      <p>Third-party reputation results are advisory and do not automatically quarantine files. Unsigned hash and domain lists are rejected. Keep the private signing key outside this project and never include it in the installer.</p>`;
    const save = async () => {
      const update = { signedFeedUrl: $('#usigned').value };
      if ($('#uv').value) update.vtKey = $('#uv').value;
      if ($('#umb').value) update.mbKey = $('#umb').value;
      await call('settings:set', update);
      $('#uv').value = '';
      $('#umb').value = '';
    };
    const r = document.createElement('div'); r.className = 'row';
    r.append(
      btn('Save', async () => { try { await save(); toast('Settings saved securely'); } catch (e) { fail(e); } }),
      btn('Update signed definitions', async () => { try { await save(); const x = await call('defs:signed'); toast(`Verified sequence ${x.sequence}: ${x.hashes} malware hashes, ${x.domains} domains`); refresh(); m.close(); } catch (e) { fail(e); } }),
      btn('Clear VirusTotal key', async () => { try { await call('settings:set', { vtKey: '' }); toast('VirusTotal key cleared'); m.close(); } catch (e) { fail(e); } }),
      btn('Clear MalwareBazaar key', async () => { try { await call('settings:set', { mbKey: '' }); toast('MalwareBazaar key cleared'); m.close(); } catch (e) { fail(e); } })
    );
    m.body.append(r);
  }), { style: 'margin-top:14px' }));
  $('#toolgrid').append(d); ro.observe(d);
}
})();