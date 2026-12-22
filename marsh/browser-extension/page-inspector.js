'use strict';
(function installMarshPageInspector(root) {
  const MAX_SCRIPTS = 200, MAX_SCRIPT_CHARS = 1024 * 1024, MAX_FORMS = 100, MAX_FRAMES = 100;
  const clamp = n => Math.max(0, Math.min(100, Math.round(Number(n) || 0)));
  const safeText = (value, max) => String(value || '').slice(0, max);

  // Small, transparent watchlist for typo-squatted domains. This is a warning
  // signal only: it is not a complete public-suffix database or URL reputation
  // service, and it never blocks a page by itself.
  const BRAND_DOMAINS = Object.freeze([
    'amazon.com', 'apple.com', 'discord.com', 'dropbox.com', 'facebook.com',
    'github.com', 'google.com', 'instagram.com', 'microsoft.com',
    'netflix.com', 'paypal.com', 'roblox.com', 'steamcommunity.com'
  ]);
  // These sites are excluded only from typo-domain warnings. Their page code,
  // forms, frames, and visible content are still inspected.
  const KNOWN_GOOD_DOMAINS = Object.freeze([
    'amazon.com', 'apple.com', 'cloudflare.com', 'discord.com', 'dropbox.com',
    'facebook.com', 'github.com', 'google.com', 'instagram.com', 'microsoft.com',
    'mozilla.org', 'netflix.com', 'npmjs.com', 'paypal.com', 'python.org',
    'reddit.com', 'roblox.com', 'stackoverflow.com', 'steamcommunity.com',
    'wikipedia.org', 'w3.org'
  ]);
  // Keep this list aligned with script-policy.js. It is a bounded fallback,
  // not a complete Public Suffix List; unknown suffix structures remain a
  // reason to avoid treating hostnames as verified brand identities.
  const COMPOUND_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au',
    'edu.au', 'co.nz', 'org.nz', 'com.br', 'com.cn', 'com.sg', 'com.jp',
    'co.jp', 'co.in', 'firm.in', 'net.in', 'org.in', 'co.za', 'com.mx',
    'com.tr', 'com.tw', 'com.hk', 'com.ar', 'com.my', 'com.ph', 'com.ng'
  ]);

  function registeredDomain(hostname) {
    const labels = String(hostname || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
    if (labels.length < 2) return labels.join('.');
    const suffix2 = labels.slice(-2).join('.');
    return labels.slice(-(COMPOUND_SUFFIXES.has(suffix2) ? 3 : 2)).join('.');
  }

  function editDistanceAtMostOne(a, b) {
    if (a === b) return 0;
    if (Math.abs(a.length - b.length) > 1) return 2;
    let i = 0, j = 0, edits = 0;
    while (i < a.length && j < b.length) {
      if (a[i] === b[j]) { i++; j++; continue; }
      if (++edits > 1) return 2;
      // Catch a common typo-squatting pattern: two adjacent characters swapped.
      if (i + 1 < a.length && j + 1 < b.length && a[i] === b[j + 1] && a[i + 1] === b[j]) { i += 2; j += 2; continue; }
      if (a.length > b.length) i++;
      else if (b.length > a.length) j++;
      else { i++; j++; }
    }
    if (i < a.length || j < b.length) edits++;
    return edits;
  }

  function typoDomainFinding(pageUrl) {
    let hostname;
    try { hostname = new URL(pageUrl).hostname.toLowerCase().replace(/\.$/, ''); }
    catch { return null; }
    if (!hostname || hostname.includes(':')) return null;
    if (KNOWN_GOOD_DOMAINS.some(domain => hostname === domain || hostname.endsWith('.' + domain))) return null;
    const registered = registeredDomain(hostname);
    const label = registered.split('.')[0] || '';
    if (!label || BRAND_DOMAINS.includes(registered)) return null;

    for (const official of BRAND_DOMAINS) {
      const brand = official.split('.')[0];
      const confusable = label.replace(/[0]/g, 'o').replace(/[1i]/g, 'l').replace(/[3]/g, 'e').replace(/[5]/g, 's').replace(/[7]/g, 't').replace(/[8]/g, 'b');
      if (label.length >= 5 && label !== brand && confusable === brand) {
        return { brand, reason: 'The registered domain substitutes visually similar characters for a well-known brand name.' };
      }
      if (label.length >= 5 && editDistanceAtMostOne(label, brand) === 1) {
        return { brand, reason: 'The registered domain is one character away from a well-known brand domain.' };
      }
      const labels = hostname.split('.');
      if (labels.slice(0, -2).some(part => part === brand) && registered !== official) {
        return { brand, reason: 'A well-known brand name appears in a subdomain, but the registered domain belongs to another site.' };
      }
    }
    return null;
  }

  function internationalizedDomainLabel(rawUrl) {
    try {
      const host = new URL(rawUrl).hostname.toLowerCase();
      return host.split('.').find(label => label.startsWith('xn--')) || null;
    } catch { return null; }
  }

  function crossOrigin(pageUrl, targetUrl) {
    try { return new URL(targetUrl, pageUrl).origin !== new URL(pageUrl).origin; }
    catch { return false; }
  }

  function analyze(snapshot = {}) {
    const pageUrl = safeText(snapshot.pageUrl, 2048);
    const pageText = safeText(snapshot.pageText, 100000);
    const links = Array.isArray(snapshot.links) ? snapshot.links.slice(0, 300) : [];
    const scripts = Array.isArray(snapshot.scripts) ? snapshot.scripts.slice(0, MAX_SCRIPTS) : [];
    const forms = Array.isArray(snapshot.forms) ? snapshot.forms.slice(0, MAX_FORMS) : [];
    const frames = Array.isArray(snapshot.frames) ? snapshot.frames.slice(0, MAX_FRAMES) : [];
    const findings = [], categories = new Set();
    let score = 0, scriptBytes = 0;
    const add = (points, message, category) => {
      score += points; categories.add(category);
      if (!findings.includes(message)) findings.push(message);
    };

    const visibleText = pageText.toLowerCase();
    const urgencyTerms = ['account suspended', 'act immediately', 'urgent action required', 'verify now', 'payment failed'];
    const credentialTerms = ['password', 'sign in', 'log in', 'bank account', 'credit card'];
    const urgencyHits = urgencyTerms.filter(term => visibleText.includes(term)).length;
    const credentialHits = credentialTerms.filter(term => visibleText.includes(term)).length;
    if (urgencyHits > 0 && credentialHits > 0) add(20, 'Page text combines urgent account or payment language with credential or financial prompts.', 'content');

    const sensitiveFormPresent = forms.some(form =>
      Number(form && form.passwordFields) > 0 || Number(form && form.sensitiveFields) > 0);
    if (sensitiveFormPresent) {
      try {
        const pageDomain = registeredDomain(new URL(pageUrl).hostname);
        const visibleWords = new Set(visibleText.split(/[^a-z0-9]+/).filter(Boolean));
        for (const officialDomain of BRAND_DOMAINS) {
          const brandName = officialDomain.split('.')[0];
          if (pageDomain !== officialDomain && visibleWords.has(brandName)) {
            add(35, 'Page content mentions ' + brandName + ' while collecting credentials or financial details on an unrelated domain.', 'brand-impersonation');
            break;
          }
        }
      } catch {}
    }

    const idnLabel = internationalizedDomainLabel(pageUrl);
    if (idnLabel) add(35, 'The website uses an internationalized (punycode) hostname. Verify the exact domain carefully before entering credentials.', 'url');

    const typo = typoDomainFinding(pageUrl);
    if (typo) add(45, typo.reason + ' Possible impersonation of ' + typo.brand + '.', 'url');

    const checkedLinkHosts = new Set();
    for (const link of links) {
      const label = safeText(link && link.text, 300).trim();
      const destination = safeText(link && link.href, 2048);
      if (!destination) continue;
      if (/^javascript:/i.test(destination.trim()) || /^data:text\/(?:html|javascript)/i.test(destination.trim())) {
        add(55, 'A page link uses an executable javascript: or HTML/JavaScript data: URL.', 'link');
        continue;
      }
      try {
        const parsedDestination = new URL(destination, pageUrl);
        const actualHost = parsedDestination.hostname.toLowerCase().replace(/^www\./, '');
        if (internationalizedDomainLabel(parsedDestination.href)) {
          add(35, 'A page link leads to an internationalized (punycode) hostname. Verify the exact destination before signing in.', 'url');
        }
        if (actualHost && !checkedLinkHosts.has(actualHost)) {
          checkedLinkHosts.add(actualHost);
          const destinationTypo = typoDomainFinding(parsedDestination.href);
          if (destinationTypo) {
            add(45, 'A page link points to a domain that resembles ' + destinationTypo.brand + '.', 'url');
          }
        }
        if (!label || !/^(?:https?:\/\/)?(?:www\.)?[a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s]*)?$/i.test(label)) continue;
        const shownHost = new URL(/^https?:\/\//i.test(label) ? label : 'https://' + label).hostname.toLowerCase().replace(/^www\./, '');
        if (shownHost && actualHost && registeredDomain(shownHost) !== registeredDomain(actualHost)) {
          add(35, 'A link displays one website address but directs the visitor to a different host.', 'link');
          break;
        }
      } catch {}
    }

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
      // A strong static indicator requires all three: password-field access,
      // value/form-data extraction, and a literal cross-origin network target.
      // This is a review signal, not proof of credential theft.
      const readsPasswordField = /(?:input\\s*\\[\\s*type\\s*=\\s*['"]password['"]|type\\s*[:=]\\s*['"]password['"]|password(?:Input|Field))/i.test(body);
      const readsFieldValue = /(?:\\.value\\b|new\\s+FormData\\s*\\()/i.test(body);
      if (readsPasswordField && readsFieldValue) {
        const networkTargets = [];
        const directRequest = /(?:fetch|sendBeacon|axios\\.(?:post|put))\\s*\\(\\s*['"`]([^'"`]{1,500})['"`]/gi;
        const xhrRequest = /\\.open\\s*\\(\\s*['"`](?:GET|POST|PUT|PATCH)['"`]\\s*,\\s*['"`]([^'"`]{1,500})['"`]/gi;
        for (const pattern of [directRequest, xhrRequest]) {
          let match;
          while ((match = pattern.exec(body)) && networkTargets.length < 12) networkTargets.push(match[1]);
        }
        if (networkTargets.some(target => crossOrigin(pageUrl, target))) {
          add(45, 'Script may read a password field and send data to a different website; verify the destination.', 'script-exfiltration');
        }
      }
      if (scriptBytes >= MAX_SCRIPT_CHARS) break;
    }
    for (const form of forms) {
      if (!form) continue;
      const action = safeText(form.action, 2048).trim();
      if (/^javascript:/i.test(action) || /^data:text\/(?:html|javascript)/i.test(action)) {
        add(55, 'A form uses an executable javascript: or HTML/JavaScript data: action.', 'form');
      }
      const passwordFields = Number(form.passwordFields) || 0;
      const sensitiveFields = Math.max(passwordFields, Number(form.sensitiveFields) || 0);
      if (sensitiveFields < 1) continue;
      const hasPassword = passwordFields > 0;
      const insecure = /^http:/i.test(safeText(form.action, 2048));
      const foreign = crossOrigin(pageUrl, safeText(form.action, 2048));
      if (insecure) add(hasPassword ? 55 : 50,
        hasPassword ? 'A password form submits over unencrypted HTTP.' : 'A payment or financial form submits sensitive fields over unencrypted HTTP.', 'credentials');
      else if (foreign) add(hasPassword ? 25 : 35,
        hasPassword ? 'A password form submits credentials to a different origin.' : 'A payment or financial form submits sensitive fields to a different origin.', 'credentials');
      if (foreign && Number(form.hiddenSensitiveFields ?? form.hiddenPasswordFields) > 0) {
        add(35, 'A cross-origin form contains hidden credential or financial fields.', 'credentials');
      }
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
      inspected: { scripts: scripts.length, forms: forms.length, frames: frames.length, links: links.length, pageTextCharacters: pageText.length, inlineScriptCharacters: scriptBytes } };
  }
  const api = Object.freeze({ analyze, MAX_SCRIPTS, MAX_SCRIPT_CHARS, MAX_FORMS, MAX_FRAMES });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MarshPageInspector = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
