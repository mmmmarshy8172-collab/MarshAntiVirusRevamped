'use strict';
(function installMarshPageInspector(root) {
  const MAX_SCRIPTS = 200, MAX_SCRIPT_CHARS = 1024 * 1024, MAX_FORMS = 100, MAX_FRAMES = 100;
  const clamp = n => Math.max(0, Math.min(100, Math.round(Number(n) || 0)));
  const safeText = (value, max) => String(value || '').slice(0, max);
  function crossOrigin(pageUrl, targetUrl) {
    try { return new URL(targetUrl, pageUrl).origin !== new URL(pageUrl).origin; }
    catch { return false; }
  }
  function analyze(snapshot = {}) {
    const pageUrl = safeText(snapshot.pageUrl, 2048);
    const scripts = Array.isArray(snapshot.scripts) ? snapshot.scripts.slice(0, MAX_SCRIPTS) : [];
    const forms = Array.isArray(snapshot.forms) ? snapshot.forms.slice(0, MAX_FORMS) : [];
    const frames = Array.isArray(snapshot.frames) ? snapshot.frames.slice(0, MAX_FRAMES) : [];
    const findings = [], categories = new Set();
    let score = 0, scriptBytes = 0;
    const add = (points, message, category) => {
      score += points; categories.add(category);
      if (!findings.includes(message)) findings.push(message);
    };
    for (const script of scripts) {
      const src = safeText(script && script.src, 2048);
      const body = safeText(script && script.text, Math.max(0, MAX_SCRIPT_CHARS - scriptBytes));
      scriptBytes += body.length;
      if (/^data:text\/(?:javascript|html)/i.test(src)) add(55, 'A script uses an executable data: URL.', 'script');
      if (/(?:eval\s*\(|new\s+Function\s*\()[\s\S]{0,500}(?:atob\s*\(|fromCharCode\s*\()/i.test(body) ||
          /(?:atob\s*\(|fromCharCode\s*\()[\s\S]{0,500}(?:eval\s*\(|new\s+Function\s*\()/i.test(body)) {
        add(60, 'Inline script combines encoded content with dynamic code execution.', 'script');
      }
      if (/document\.write\s*\([^)]{0,300}unescape\s*\(/i.test(body)) add(35, 'Inline script writes decoded or escaped content directly into the page.', 'script');
      if (scriptBytes >= MAX_SCRIPT_CHARS) break;
    }
    for (const form of forms) {
      if (!form || Number(form.passwordFields) < 1) continue;
      const insecure = /^http:/i.test(safeText(form.action, 2048));
      const foreign = crossOrigin(pageUrl, safeText(form.action, 2048));
      if (insecure) add(55, 'A password form submits over unencrypted HTTP.', 'credentials');
      else if (foreign) add(25, 'A password form submits credentials to a different origin.', 'credentials');
      if (foreign && Number(form.hiddenPasswordFields) > 0) add(35, 'A cross-origin credential form contains hidden password fields.', 'credentials');
    }
    for (const frame of frames) {
      if (frame && frame.hidden && frame.src && crossOrigin(pageUrl, safeText(frame.src, 2048)) && !frame.sandbox) {
        add(15, 'A hidden, unsandboxed frame loads from another origin.', 'frame');
        break;
      }
    }
    const bounded = clamp(score);
    const independentSignals = categories.size;
    const risk = bounded >= 85 && independentSignals >= 2 ? 'block' : bounded >= 65 ? 'high' : bounded >= 35 ? 'review' : 'low';
    return { score: bounded, risk, independentSignals, findings: findings.slice(0, 8),
      inspected: { scripts: scripts.length, forms: forms.length, frames: frames.length, inlineScriptCharacters: scriptBytes } };
  }
  const api = Object.freeze({ analyze, MAX_SCRIPTS, MAX_SCRIPT_CHARS, MAX_FORMS, MAX_FRAMES });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MarshPageInspector = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
