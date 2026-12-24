'use strict';
(() => {
  if (window.top !== window || !document.documentElement || !globalThis.MarshPageInspector) return;
  const HOST_ID = 'marsh-page-inspector-host';
  const MAX_SCRIPTS = 200, MAX_SCRIPT_CHARS = 1024 * 1024;
  let timer = null, scanRunning = false, scanPending = false, dismissedSignature = '', lastRisk = '';
  function isHidden(element) {
    try {
      const style = getComputedStyle(element), rect = element.getBoundingClientRect();
      return element.hidden || style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0 || rect.width < 2 || rect.height < 2;
    } catch { return false; }
  }
  const MAX_EXTERNAL_SCRIPT_FETCHES = 8, MAX_EXTERNAL_SCRIPT_BYTES = 128 * 1024;
  const externalScriptCache = new Map();
  async function fetchExternalScript(url) {
    if (externalScriptCache.has(url)) return externalScriptCache.get(url);
    while (externalScriptCache.size >= 32) externalScriptCache.delete(externalScriptCache.keys().next().value);
    const pending = chrome.runtime.sendMessage({ type: 'inspect-external-script', url })
      .then(result => {
        if (result && result.ok && typeof result.text === 'string') return result.text.slice(0, MAX_EXTERNAL_SCRIPT_BYTES);
        externalScriptCache.delete(url);
        return '';
      })
      .catch(() => { externalScriptCache.delete(url); return ''; });
    externalScriptCache.set(url, pending);
    return pending;
  }
  async function readExternalScripts(scripts) {
    const output = scripts.map(script => ({ ...script }));
    const inlineBytes = output.reduce((total, script) => total + String(script.text || '').length, 0);
    let remaining = Math.max(0, MAX_SCRIPT_CHARS - inlineBytes);
    if (!remaining) return output;
    const candidates = output.map((script, index) => ({ script, index }))
      .filter(item => item.script.src && !/^data:/i.test(item.script.src))
      .slice(0, MAX_EXTERNAL_SCRIPT_FETCHES);
    const fetched = await Promise.all(candidates.map(async item => ({
      index: item.index, text: await (async () => { try { return await fetchExternalScript(new URL(item.script.src, location.href).href); } catch { return ''; } })()
    })));
    for (const item of fetched) {
      if (!item.text || remaining <= 0) continue;
      const text = item.text.slice(0, remaining);
      output[item.index].text = text;
      remaining -= text.length;
    }
    return output;
  }
  const MAX_PAGE_TEXT_CHARS = 100000, MAX_PAGE_TEXT_NODES = 10000;
  function readPageText() {
    const root = document.body;
    if (!root) return '';
    let walker;
    try { walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT); }
    catch { return ''; }
    const chunks = [];
    let length = 0, visited = 0;
    while (length < MAX_PAGE_TEXT_CHARS && visited < MAX_PAGE_TEXT_NODES) {
      const node = walker.nextNode();
      if (!node) break;
      visited++;
      const parent = node.parentElement;
      if (!parent || (parent.closest && parent.closest('#' + HOST_ID + ',script,style,noscript,template,svg'))) continue;
      const value = String(node.nodeValue || '').slice(0, MAX_PAGE_TEXT_CHARS - length).replace(/\s+/g, ' ').trim();
      if (!value) continue;
      const piece = value.slice(0, MAX_PAGE_TEXT_CHARS - length);
      chunks.push(piece);
      length += piece.length + 1;
    }
    return chunks.join(' ');
  }
  function readLinkLabel(link) {
    try {
      const walker = document.createTreeWalker(link, NodeFilter.SHOW_TEXT);
      const chunks = [];
      let length = 0, visited = 0;
      while (length < 300 && visited < 100) {
        const node = walker.nextNode();
        if (!node) break;
        visited++;
        const parent = node.parentElement;
        if (!parent || (parent.closest && parent.closest('#' + HOST_ID + ',script,style,noscript,template,svg'))) continue;
        const value = String(node.nodeValue || '').slice(0, 300 - length).replace(/\s+/g, ' ').trim();
        if (!value) continue;
        const piece = value.slice(0, 300 - length);
        chunks.push(piece);
        length += piece.length + 1;
      }
      const label = chunks.join(' ').slice(0, 300);
      return label || String(link.getAttribute('aria-label') || link.getAttribute('title') || '').slice(0, 300);
    } catch {
      return String(link.getAttribute('aria-label') || link.getAttribute('title') || '').slice(0, 300);
    }
  }
  function snapshot() {
    let remaining = MAX_SCRIPT_CHARS;
    const scripts = [];
    for (const element of Array.from(document.scripts).slice(0, MAX_SCRIPTS)) {
      const src = String(element.getAttribute('src') || '').slice(0, 2048);
      const text = src ? '' : String(element.textContent || '').slice(0, remaining);
      remaining = Math.max(0, remaining - text.length);
      scripts.push({ src, text });
      if (remaining <= 0) break;
    }
    const forms = Array.from(document.forms).slice(0, 100).map(form => {
      const inputs = Array.from(form.querySelectorAll('input'));
      const passwords = inputs.filter(input => String(input.type || '').toLowerCase() === 'password');
      const financials = inputs.filter(input => {
        const autocomplete = String(input.getAttribute('autocomplete') || '').toLowerCase();
        const hints = [input.name, input.id, autocomplete, input.getAttribute('placeholder')].map(value => String(value || '').slice(0, 100))
          .filter(Boolean).join(' ').slice(0, 300).toLowerCase();
        return autocomplete.startsWith('cc-') ||
          /\b(?:card|cvv|cvc|iban|routing|account(?:[ _-]?number)?|credit)\b/.test(hints);
      });
      const sensitive = [...new Set([...passwords, ...financials])];
      return {
        action: String(form.getAttribute('action') || location.href).slice(0, 2048),
        passwordFields: passwords.length,
        sensitiveFields: sensitive.length,
        hiddenPasswordFields: passwords.filter(isHidden).length,
        hiddenSensitiveFields: sensitive.filter(isHidden).length
      };
    });
    const frames = Array.from(document.querySelectorAll('iframe')).slice(0, 100).map(frame => ({
      src: String(frame.getAttribute('src') || '').slice(0, 2048), hidden: isHidden(frame), sandbox: frame.hasAttribute('sandbox'), title: String(frame.getAttribute('title') || '').slice(0, 200)
    }));
    const pageText = readPageText();
    const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 300).map(a => ({ href: String(a.href || '').slice(0, 2048), text: readLinkLabel(a) }));
    return { pageUrl: location.href, pageText, links, scripts, forms, frames };
  }
  function showWarning(result) {
    if (result.score < 35) {
      const existing = document.getElementById(HOST_ID);
      if (existing) existing.remove();
      lastRisk = '';
      dismissedSignature = '';
      return;
    }
    const signature = result.risk + ':' + result.findings.join('|');
    if (signature === lastRisk || signature === dismissedSignature) return;
    lastRisk = signature;
    let host = document.getElementById(HOST_ID);
    if (!host) {
      host = document.createElement('div'); host.id = HOST_ID;
      host.style.cssText = 'all:initial;position:fixed;z-index:2147483647;top:12px;right:12px;width:min(390px,calc(100vw - 24px));';
      document.documentElement.appendChild(host);
    }
    const root = host.shadowRoot || host.attachShadow({ mode: 'open' });
    root.replaceChildren();
    const style = document.createElement('style');
    style.textContent = ':host{all:initial}section{font:13px/1.45 Segoe UI,Arial,sans-serif;color:#f5f7ff;background:#10182a;border:1px solid #e3ad54;border-radius:14px;padding:13px 14px;box-shadow:0 10px 34px #0008}strong{display:block;font-size:14px;margin-bottom:5px}p{margin:5px 0;color:#d4d9e8}ul{margin:7px 0 0;padding-left:18px;color:#f4dcae}button{float:right;border:1px solid #8190a9;border-radius:8px;background:#263550;color:#fff;padding:5px 9px;cursor:pointer}';
    const section = document.createElement('section'), close = document.createElement('button');
    close.type = 'button'; close.textContent = 'Dismiss';
    close.addEventListener('click', () => { dismissedSignature = signature; host.remove(); });
    const heading = document.createElement('strong'); heading.textContent = 'Marsh found suspicious page indicators';
    const message = document.createElement('p');
    message.textContent = 'This local heuristic check is not a malware verdict. Avoid entering passwords or payment details until you verify the website.';
    const list = document.createElement('ul');
    for (const finding of result.findings) { const item = document.createElement('li'); item.textContent = finding; list.appendChild(item); }
    section.append(close, heading, message, list); root.append(style, section);
  }
  async function runScan() {
    timer = null;
    if (scanRunning) {
      scanPending = true;
      return;
    }

    scanRunning = true;
    try {
      const page = snapshot();
      page.scripts = await readExternalScripts(page.scripts);
      const result = globalThis.MarshPageInspector.analyze(page);
      if (result.risk === 'block') {
        const response = await chrome.runtime.sendMessage({
          type: 'block-suspicious-page', score: result.score,
          independentSignals: result.independentSignals, findings: result.findings
        }).catch(() => null);
        if (response && response.ok) return;
      }
      showWarning(result);
    } catch (error) {
      console.debug('[Marsh Web Protection] Page inspection was incomplete:', error);
    } finally {
      scanRunning = false;
      if (scanPending) {
        scanPending = false;
        schedule();
      }
    }
  }

  // Debounce page activity, prevent overlapping scans, and run a follow-up
  // pass when the document changes while script inspection is still pending.
  function schedule() {
    if (timer !== null) return;
    if (scanRunning) {
      scanPending = true;
      return;
    }
    timer = setTimeout(runScan, 750);
  }

  chrome.runtime.onMessage.addListener((message, sender) => {
    if (!message || message.type !== 'marsh-page-navigation' || sender.id !== chrome.runtime.id) return false;
    externalScriptCache.clear();
    schedule();
    return false;
  });

  window.addEventListener('popstate', schedule, { passive: true });
  window.addEventListener('hashchange', schedule, { passive: true });
  schedule();
  try {
    const observer = new MutationObserver(records => {
      if (records.some(record => {
        const target = record.target && record.target.nodeType === 1 ? record.target : record.target?.parentElement;
        if (target && target.closest && target.closest('#' + HOST_ID)) return false;
        return record.type === 'childList' || record.type === 'attributes' || record.type === 'characterData';
      })) schedule();
    });
    observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, characterData: true, attributeFilter: ['src','href','action','type','style','hidden','aria-hidden','aria-label','title','name','id','autocomplete','placeholder','sandbox'] });
  } catch {}
})();
